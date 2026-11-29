mod agent;
mod argocd;
mod config;
mod gitops;
mod k8s;
mod memory;
mod metrics;
mod observability;
mod redact;

use crate::agent::SreAgent;
use crate::config::Config;
use crate::k8s::{K8sClient, unhealthy_workloads};
use crate::memory::MemoryStore;
use crate::metrics::SreMetrics;
use crate::observability::{ObsClient, alert_to_anomaly};
use anyhow::Context;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

struct AppState {
    cfg: Config,
    k8s: K8sClient,
    obs: ObsClient,
    memory: Arc<MemoryStore>,
    metrics: Arc<SreMetrics>,
    agent: Arc<SreAgent>,
    /// Serialize LLM investigations so the single RX 6700 XT is never flooded.
    gate: Arc<Semaphore>,
}

fn json_resp(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn text_resp(status: StatusCode, ct: &'static str, body: String) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    resp
}

async fn run_heartbeat_once(state: &Arc<AppState>) {
    run_heartbeat(state, None).await
}

/// `focus` = "<ns>/<name prefix>": only those pods, without the frozen/Pending grace
/// (chaos test suite: seconds instead of 5-10 min). The timer always passes None.
async fn run_heartbeat(state: &Arc<AppState>, focus: Option<String>) {
    state
        .metrics
        .heartbeats_total
        .fetch_add(1, Ordering::Relaxed);

    let mut anomalies;
    if let Some(f) = &focus {
        // "<ns>/<pod prefix>" targets pods, "argocd/<app>" targets an ArgoCD Application.
        let needle = match f.strip_prefix("argocd/") {
            Some(app) => format!("ArgoCD Application '{app}'"),
            None => format!("Pod {f}"),
        };
        anomalies = state.k8s.scan_anomalies_with(true).await;
        anomalies.retain(|a| a.summary.starts_with(&needle));
    } else {
        anomalies = state.k8s.scan_anomalies().await;
        anomalies.extend(state.obs.fetch_firing_alerts().await);
        anomalies.extend(
            state
                .obs
                .scan_infra_anomalies(&state.cfg.dns_probe_server)
                .await,
        );
    }

    if anomalies.is_empty() {
        state.metrics.cluster_healthy.store(1, Ordering::Relaxed);
        info!("heartbeat: cluster 100% healthy (0 anomalies)");
        return;
    }

    state.metrics.cluster_healthy.store(0, Ordering::Relaxed);
    state
        .metrics
        .anomalies_detected_total
        .fetch_add(anomalies.len() as u64, Ordering::Relaxed);

    let down = unhealthy_workloads(&anomalies); // counted before cooldown filtering

    // Filter out anomalies still under alert cooldown to avoid spamming LLM / Discord
    // A focused (test) heartbeat was asked for these pods explicitly: it still claims the
    // cooldown (so the timer stays quiet) but is not blocked by an earlier claim.
    let fresh: Vec<_> = anomalies
        .into_iter()
        .filter(|a| {
            state
                .memory
                .try_claim_cooldown(&a.fingerprint, state.cfg.alert_cooldown_secs)
                || focus.is_some()
        })
        .collect();

    if fresh.is_empty() {
        info!("heartbeat: anomalies detected but all within cooldown");
        return;
    }

    let Ok(_permit) = state.gate.clone().acquire_owned().await else {
        return;
    };

    let list = fresh
        .iter()
        .map(|a| format!("- {}", a.summary))
        .collect::<Vec<_>>()
        .join("\n");
    let cascade = if down >= state.cfg.cascade_threshold {
        format!(
            "⚠ PANNE EN CASCADE PROBABLE : {down} applications en panne en même temps. Cherche d'abord \
             une cause commune (DNS AdGuard, apiserver/kine lent, disque plein, nœud) avec Prometheus et \
             les events ; les redémarrages sont bloqués.\n\n"
        )
    } else {
        String::new()
    };
    let prompt = format!(
        "{cascade}Anomalies détectées lors du heartbeat proactif sur `media-01` :\n{list}\n\n\
         Investigue ces anomalies avec tes outils (logs, events, Prometheus, runbook), \
         applique une remédiation sûre si pertinent et produis le rapport JSON final."
    );

    info!(
        count = fresh.len(),
        "waking local LLM for autonomous investigation"
    );
    match state.agent.investigate("heartbeat", &prompt, true).await {
        Ok(rep) => {
            info!(severity = %rep.severity, title = %rep.title, tools = rep.tool_calls, "investigation completed")
        }
        Err(err) => {
            error!(error = %err, "autonomous investigation failed, cooldowns released for retry");
            for a in &fresh {
                state.memory.release_cooldown(&a.fingerprint);
            }
        }
    }
}

async fn handle_http(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    match (method, path.as_str()) {
        (Method::GET, "/healthz" | "/readyz") => Ok(text_resp(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            "ok\n".into(),
        )),
        (Method::GET, "/metrics") => Ok(text_resp(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            state.metrics.render_prometheus(),
        )),
        (Method::GET, "/status") => {
            let recent = state.memory.recent_incidents(10);
            Ok(json_resp(
                StatusCode::OK,
                json!({
                    "healthy": state.metrics.cluster_healthy.load(Ordering::Relaxed) == 1,
                    "llm_url": state.cfg.llm_url,
                    "llm_model": state.cfg.llm_model,
                    "auto_remediate": state.cfg.auto_remediate,
                    "heartbeats": state.metrics.heartbeats_total.load(Ordering::Relaxed),
                    "llm_invocations": state.metrics.llm_invocations_total.load(Ordering::Relaxed),
                    "remediations": state.metrics.remediations_total.load(Ordering::Relaxed),
                    "recent_incidents": recent,
                }),
            ))
        }
        // On-demand heartbeat (same code path as the timer), used by the chaos test suite.
        (Method::POST, "/heartbeat") => {
            let body = req.into_body().collect().await.map(|b| b.to_bytes());
            let focus = body
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| v["focus"].as_str().map(str::to_string));
            let st = Arc::clone(&state);
            tokio::spawn(async move { run_heartbeat(&st, focus).await });
            Ok(json_resp(StatusCode::ACCEPTED, json!({"accepted": true})))
        }
        (Method::POST, "/ask") => {
            let Ok(collected) = req.into_body().collect().await else {
                return Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid body"}),
                ));
            };
            let body_json: Value =
                serde_json::from_slice(&collected.to_bytes()).unwrap_or(json!({}));
            let prompt = body_json["prompt"]
                .as_str()
                .unwrap_or("Fais un bilan rapide de la santé du cluster media-01.");
            let notify = body_json["notify_discord"].as_bool().unwrap_or(false);
            let Ok(_permit) = state.gate.clone().acquire_owned().await else {
                return Ok(json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "busy"}),
                ));
            };
            match state.agent.investigate("manual-ask", prompt, notify).await {
                Ok(rep) => Ok(json_resp(StatusCode::OK, json!(rep))),
                Err(err) => Ok(json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": err.to_string()}),
                )),
            }
        }
        (Method::POST, "/webhook/alertmanager") => {
            state
                .metrics
                .webhooks_received_total
                .fetch_add(1, Ordering::Relaxed);
            let Ok(collected) = req.into_body().collect().await else {
                return Ok(json_resp(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid body"}),
                ));
            };
            let payload: Value = serde_json::from_slice(&collected.to_bytes()).unwrap_or(json!({}));
            // Same fingerprint as the heartbeat: an alert is investigated once per cooldown,
            // whichever path sees it first (and Alertmanager group re-sends are absorbed).
            let alerts: Vec<_> = payload["alerts"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|a| a["status"].as_str() == Some("firing"))
                        .filter_map(alert_to_anomaly)
                        .filter(|an| {
                            state
                                .memory
                                .try_claim_cooldown(&an.fingerprint, state.cfg.alert_cooldown_secs)
                        })
                        .collect()
                })
                .unwrap_or_default();

            if !alerts.is_empty() {
                let st = Arc::clone(&state);
                let list: Vec<String> = alerts.iter().map(|a| format!("- {}", a.summary)).collect();
                let prompt = format!(
                    "Alerte(s) Alertmanager reçue(s) en temps réel :\n{}\n\n\
                     Diagnostique avec tes outils, applique une remédiation sûre si approprié et produis le rapport JSON.",
                    list.join("\n")
                );
                let fingerprints: Vec<String> =
                    alerts.iter().map(|a| a.fingerprint.clone()).collect();
                tokio::spawn(async move {
                    let Ok(_permit) = st.gate.clone().acquire_owned().await else {
                        return;
                    };
                    if let Err(err) = st.agent.investigate("alertmanager", &prompt, true).await {
                        warn!(error = %err, "alertmanager webhook investigation failed, cooldowns released");
                        for f in &fingerprints {
                            st.memory.release_cooldown(f);
                        }
                    }
                });
            }
            Ok(json_resp(
                StatusCode::ACCEPTED,
                json!({"accepted": true, "firing_alerts": alerts.len()}),
            ))
        }
        _ => Ok(text_resp(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "not found\n".into(),
        )),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = Config::from_env();
    let k8s = K8sClient::in_cluster()?;
    let obs = ObsClient::new(
        cfg.prometheus_url.clone(),
        cfg.alertmanager_url.clone(),
        cfg.loki_url.clone(),
        cfg.discord_webhook_url.clone(),
        cfg.discord_critical_webhook_url.clone(),
    )?;
    let memory = Arc::new(MemoryStore::open(&cfg.state_db_path)?);
    let metrics = Arc::new(SreMetrics::default());
    let agent = Arc::new(SreAgent::new(
        cfg.clone(),
        k8s.clone(),
        obs.clone(),
        Arc::clone(&memory),
        Arc::clone(&metrics),
    )?);

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        k8s,
        obs,
        memory,
        metrics,
        agent,
        gate: Arc::new(Semaphore::new(1)),
    });

    // Proactive heartbeat loop
    if cfg.heartbeat_interval_secs > 0 {
        let hb_state = Arc::clone(&state);
        let interval = cfg.heartbeat_interval_secs;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            run_heartbeat_once(&hb_state).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(interval));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                run_heartbeat_once(&hb_state).await;
            }
        });
    }

    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .with_context(|| format!("failed to bind {}", cfg.listen_addr))?;

    info!(
        listen = %cfg.listen_addr,
        llm_url = %cfg.llm_url,
        llm_model = %cfg.llm_model,
        heartbeat_secs = cfg.heartbeat_interval_secs,
        auto_remediate = cfg.auto_remediate,
        "homelab-sre autonomous daemon listening"
    );

    loop {
        tokio::select! {
            accept = listener.accept() => {
                if let Ok((stream, _)) = accept {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| handle_http(req, Arc::clone(&st)));
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
            _ = shutdown_signal() => {
                info!("shutdown signal received, exiting");
                break;
            }
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
