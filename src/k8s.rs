use crate::redact::{redact_secrets, truncate_tail};
use anyhow::{Context, bail};
use reqwest::{Certificate, Client};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::time::Duration;

const SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

#[derive(Clone)]
pub struct K8sClient {
    http: Client,
    base_url: String,
    token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Anomaly {
    pub fingerprint: String,
    pub summary: String,
}

#[derive(Debug, Default)]
pub struct WorkloadHealth {
    pub pods: usize,
    pub ready: usize,
    pub restarts: u64,
}

/// A Running pod not Ready for this long is considered frozen (startup/rollouts are shorter).
const NOT_READY_GRACE_SECS: u64 = 300;
/// A Pending pod older than this is considered stuck (unschedulable, volume, init...).
const PENDING_GRACE_SECS: u64 = 600;

/// Parse a Kubernetes RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, optional fraction) to epoch secs.
pub(crate) fn parse_k8s_time_pub(s: &str) -> Option<u64> {
    parse_k8s_time(s)
}

fn parse_k8s_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[10] != b'T' || !s.ends_with('Z') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    // days_from_civil (Howard Hinnant)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// Frozen (Running but not Ready) or stuck Pending pods, which the waiting-reason scan misses.
fn pod_stuck_reason(p: &Value, now: u64) -> Option<String> {
    pod_stuck_reason_with(p, now, NOT_READY_GRACE_SECS, PENDING_GRACE_SECS)
}

fn pod_stuck_reason_with(
    p: &Value,
    now: u64,
    not_ready_grace: u64,
    pending_grace: u64,
) -> Option<String> {
    if !p["metadata"]["deletionTimestamp"].is_null() {
        return None; // terminating, not stuck
    }
    let conds = p["status"]["conditions"].as_array()?;
    let cond = |t: &str| conds.iter().find(|c| c["type"].as_str() == Some(t));
    let age_of = |c: &Value| {
        c["lastTransitionTime"]
            .as_str()
            .and_then(parse_k8s_time)
            .map(|t| now.saturating_sub(t))
    };
    match p["status"]["phase"].as_str()? {
        "Running" => {
            let ready = cond("Ready")?;
            (ready["status"].as_str() == Some("False") && age_of(ready)? >= not_ready_grace)
                .then(|| "NotReady".to_string())
        }
        "Pending" => {
            let since = p["metadata"]["creationTimestamp"]
                .as_str()
                .and_then(parse_k8s_time)?;
            if now.saturating_sub(since) < pending_grace {
                return None;
            }
            let why = cond("PodScheduled")
                .filter(|c| c["status"].as_str() == Some("False"))
                .and_then(|c| c["reason"].as_str())
                .or_else(|| {
                    p["status"]["containerStatuses"][0]["state"]["waiting"]["reason"].as_str()
                })
                .unwrap_or("Unknown");
            Some(format!("Pending({why})"))
        }
        _ => None,
    }
}

/// Stable identity of the app owning a pod: `Deployment/x`, `StatefulSet/x`, `Job/x`... or the pod name.
/// Deployment pods get a new random name on every recreation, so cooldowns must not key on it.
fn workload_key(p: &Value) -> String {
    let name = p["metadata"]["name"].as_str().unwrap_or("");
    let Some(owner) = p["metadata"]["ownerReferences"]
        .as_array()
        .and_then(|a| a.iter().find(|o| o["controller"].as_bool() == Some(true)))
    else {
        return name.to_string();
    };
    let kind = owner["kind"].as_str().unwrap_or("Owner");
    let oname = owner["name"].as_str().unwrap_or(name);
    if kind == "ReplicaSet"
        && let Some(hash) = p["metadata"]["labels"]["pod-template-hash"].as_str()
        && let Some(deploy) = oname.strip_suffix(&format!("-{hash}"))
    {
        return format!("Deployment/{deploy}");
    }
    format!("{kind}/{oname}")
}

/// ArgoCD operation stuck for this long counts as a frozen sync.
const ARGOCD_STUCK_SECS: u64 = 1200;
/// Operation pinned on an old revision while Git has moved on, for this long, is frozen.
const ARGOCD_STALE_SECS: u64 = 300;
/// Warn this long before a certificate expires (cert-manager renews at 30 days).
const CERT_EXPIRY_WARN_SECS: u64 = 14 * 86_400;

/// Revisions as a comparable list: multi-source apps use `revisions`, single-source `revision`.
fn revisions(v: &Value) -> Vec<String> {
    match v["revisions"].as_array() {
        Some(a) if !a.is_empty() => a
            .iter()
            .filter_map(|r| r.as_str().map(String::from))
            .collect(),
        _ => v["revision"]
            .as_str()
            .filter(|r| !r.is_empty())
            .map(String::from)
            .into_iter()
            .collect(),
    }
}

/// Runbook incident 2026-11-14: operation Running for long, pinned on an old revision.
pub(crate) fn argocd_stuck_sync(app: &Value, now: u64) -> Option<String> {
    let op = &app["status"]["operationState"];
    if op["phase"].as_str() != Some("Running") {
        return None;
    }
    let age = now.saturating_sub(parse_k8s_time(op["startedAt"].as_str()?)?);
    let pinned = {
        let r = revisions(&op["syncResult"]);
        if r.is_empty() {
            revisions(&op["operation"]["sync"])
        } else {
            r
        }
    };
    let latest = revisions(&app["status"]["sync"]);
    let stale = !pinned.is_empty() && !latest.is_empty() && pinned != latest;
    // Git moved on while a *failing* operation (already retried, like the lakekeeper hook,
    // retryCount 5) stays pinned: the incident signal, no need to wait 20 min. A long but healthy
    // hook (migration, bootstrap: clickhouse/lakekeeper/metaflow/seaweedfs) has no retry and
    // only counts as frozen after the full 20 min, so the agent does not cut it short.
    let retried = op["retryCount"].as_u64().unwrap_or(0) >= 1;
    if age < ARGOCD_STUCK_SECS && !(stale && retried && age >= ARGOCD_STALE_SECS) {
        return None;
    }
    let name = app["metadata"]["name"].as_str().unwrap_or("?");
    let msg = op["message"].as_str().unwrap_or("");
    Some(format!(
        "ArgoCD Application '{name}' : synchro figée, opération Running depuis {} min (retry {}). {}Message : {msg}. \
         Procédure runbook : comparer .status.operationState.syncResult.revisions à .status.sync.revisions, \
         puis annuler l'opération (patch operation=null puis status.operationState=null) pour repartir sur la dernière révision.",
        age / 60,
        op["retryCount"].as_u64().unwrap_or(0),
        if stale {
            format!("Opération épinglée sur {pinned:?} alors que Git est à {latest:?}. ")
        } else {
            String::new()
        }
    ))
}

/// Runbook incident 2026-09-12: SealedSecret Synced=False ("already exists and is not managed").
fn sealedsecret_failure(ss: &Value) -> Option<String> {
    let c = ss["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == "Synced" && c["status"] == "False")?;
    let ns = ss["metadata"]["namespace"].as_str().unwrap_or("?");
    let name = ss["metadata"]["name"].as_str().unwrap_or("?");
    let msg = c["message"].as_str().unwrap_or("");
    let hint = if msg.contains("not managed") {
        " Cause connue (runbook) : Secret orphelin sans ownerReference ; supprimer ce Secret puis redémarrer \
         le contrôleur sealed-secrets (kube-system) pour rafraîchir son cache. Action humaine (l'agent n'a pas accès aux Secrets)."
    } else {
        ""
    };
    Some(format!(
        "SealedSecret {ns}/{name} non déchiffré (Synced=False) : {msg}.{hint}"
    ))
}

/// Certificate not Ready, or expiring within CERT_EXPIRY_WARN_SECS (renewal not happening).
fn certificate_problem(c: &Value, now: u64) -> Option<(&'static str, String)> {
    let ns = c["metadata"]["namespace"].as_str().unwrap_or("?");
    let name = c["metadata"]["name"].as_str().unwrap_or("?");
    if let Some(r) = c["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["type"] == "Ready" && x["status"] == "False")
    {
        let msg = r["message"].as_str().unwrap_or("");
        return Some((
            "not-ready",
            format!(
                "Certificat {ns}/{name} non prêt : {msg}. Vérifier cert-manager, le webhook DuckDNS et le token/compte DuckDNS (runbook : comptes externes d'abord)."
            ),
        ));
    }
    let not_after = parse_k8s_time(c["status"]["notAfter"].as_str()?)?;
    let left = not_after.saturating_sub(now);
    (left < CERT_EXPIRY_WARN_SECS).then(|| {
        (
            "expiring",
            format!(
                "Certificat {ns}/{name} expire dans {} jours ({}) : le renouvellement cert-manager ne se fait pas. Vérifier les CertificateRequests/Challenges et le compte DuckDNS.",
                left / 86_400,
                c["status"]["notAfter"].as_str().unwrap_or("?")
            ),
        )
    })
}

/// A cordon this old is no longer a maintenance in progress.
const NODE_CORDON_GRACE_SECS: u64 = 1800;

/// Real test (cordon + Pending pod): the model read "unschedulable" as "node not Ready".
/// The cordon is stated by the code, with its age, from the node itself.
fn node_cordoned(node: &Value, now: u64, grace: u64) -> Option<String> {
    if node["spec"]["unschedulable"].as_bool() != Some(true) {
        return None;
    }
    let since = node["spec"]["taints"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|t| t["key"] == "node.kubernetes.io/unschedulable")
        .and_then(|t| t["timeAdded"].as_str())
        .and_then(parse_k8s_time);
    let age = since.map(|s| now.saturating_sub(s)).unwrap_or(u64::MAX);
    if age < grace {
        return None;
    }
    let name = node["metadata"]["name"].as_str().unwrap_or("?");
    let ready = node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == "Ready" && c["status"] == "True");
    Some(format!(
        "Nœud {name} cordonné (SchedulingDisabled){} et {} : aucun nouveau pod ne peut y démarrer \
         (ils restent Pending). Oubli après une maintenance ? Si elle est finie : `kubectl uncordon {name}`. \
         Ne pas redémarrer de pods (ils resteraient Pending) ; décision humaine.",
        if age == u64::MAX {
            String::new()
        } else {
            format!(" depuis {} min", age / 60)
        },
        if ready { "Ready" } else { "NON Ready" }
    ))
}

/// The scheduler's own words for a Pending pod (e.g. "0/1 nodes are available: 1 node(s)
/// were unschedulable"), so the model does not have to paraphrase them.
fn scheduler_message(p: &Value) -> Option<String> {
    if p["status"]["phase"].as_str() != Some("Pending") {
        return None;
    }
    p["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == "PodScheduled" && c["status"] == "False")?["message"]
        .as_str()
        .map(|m| m.chars().take(200).collect())
}

/// Distinct workloads with an unhealthy pod (fingerprints `pod:{ns}/{workload}:{reason}`).
/// Many at once points to a shared cause (DNS, apiserver/kine, disk, node), not N local faults.
pub fn unhealthy_workloads(anomalies: &[Anomaly]) -> usize {
    anomalies
        .iter()
        .filter(|a| a.fingerprint.starts_with("pod:"))
        .filter_map(|a| a.fingerprint.rsplit_once(':').map(|(w, _)| w))
        .collect::<HashSet<_>>()
        .len()
}

/// Code-enforced "does deleting this pod actually fix it?" rule: the LLM picks a typed motive,
/// this checks it against the pod's real state. Err = refusal text shown to the LLM.
fn restart_rationale(p: &Value, kind: &str, state_path: Option<&str>) -> Result<(), String> {
    const ESCALATE: &str = "Ne redémarre pas : escalade (correction humaine/Git).";
    if p["status"]["phase"].as_str() == Some("Pending") {
        return Err(format!(
            "pod Pending, il n'a jamais tourné : le recréer ne change rien (cause : planification, volume ou image). {ESCALATE}"
        ));
    }
    let containers: Vec<&Value> = p["spec"]["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    match kind {
        "etat_local_emptydir" => {
            let path = state_path.filter(|s| s.starts_with('/')).ok_or(
                "state_path (chemin absolu du fichier fautif) est obligatoire pour etat_local_emptydir",
            )?;
            // Longest mountPath containing the path decides which volume holds the state.
            let mount = containers
                .iter()
                .flat_map(|c| c["volumeMounts"].as_array().into_iter().flatten())
                .filter_map(|m| Some((m["mountPath"].as_str()?, m["name"].as_str()?)))
                .filter(|(mp, _)| {
                    let mp = mp.trim_end_matches('/');
                    path == mp || path.starts_with(&format!("{mp}/"))
                })
                .max_by_key(|(mp, _)| mp.len());
            let Some((mp, vname)) = mount else {
                return Err(format!(
                    "{path} est dans le système de fichiers du conteneur : il est déjà remis à zéro à chaque redémarrage du conteneur, supprimer le pod n'apporte rien. {ESCALATE}"
                ));
            };
            let vtype = p["spec"]["volumes"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|v| v["name"].as_str() == Some(vname))
                .and_then(|v| v.as_object()?.keys().find(|k| *k != "name").cloned())
                .unwrap_or_else(|| "inconnu".to_string());
            if vtype == "emptyDir" {
                Ok(())
            } else {
                Err(format!(
                    "{path} est sur le volume '{vname}' de type {vtype} (monté sur {mp}) : il survit à la suppression du pod, un redémarrage ne réparera rien. {ESCALATE}"
                ))
            }
        }
        "processus_fige" => {
            let crashing = p["status"]["containerStatuses"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["state"]["waiting"]["reason"].as_str() == Some("CrashLoopBackOff"));
            let not_ready = p["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["type"] == "Ready" && c["status"] == "False");
            if crashing {
                Err("le pod crashe en boucle, il n'est pas figé : si l'état fautif est dans un emptyDir, utilise kind=etat_local_emptydir avec state_path, sinon escalade.".to_string())
            } else if p["status"]["phase"].as_str() == Some("Running") && not_ready {
                Ok(())
            } else {
                Err(format!(
                    "processus_fige exige un pod Running mais NotReady. {ESCALATE}"
                ))
            }
        }
        other => Err(format!(
            "kind '{other}' invalide : etat_local_emptydir (avec state_path) ou processus_fige. Si aucun ne s'applique, un redémarrage ne réparera rien. {ESCALATE}"
        )),
    }
}

pub(crate) fn is_valid_k8s_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

impl K8sClient {
    pub fn in_cluster() -> anyhow::Result<Self> {
        let mut builder = Client::builder().timeout(Duration::from_secs(15));
        if let Ok(ca_pem) = fs::read(SA_CA_PATH)
            && let Ok(cert) = Certificate::from_pem(&ca_pem)
        {
            builder = builder.add_root_certificate(cert);
        }
        let token = fs::read_to_string(SA_TOKEN_PATH)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let http = builder.build().context("failed to build k8s HTTP client")?;
        Ok(Self {
            http,
            base_url: "https://kubernetes.default.svc".to_string(),
            token,
        })
    }

    async fn get_json(&self, path: &str) -> anyhow::Result<Value> {
        let Some(token) = &self.token else {
            bail!("not running inside a Kubernetes pod (no service account token)");
        };
        let url = format!("{}{path}", self.base_url);
        let resp = self.http.get(&url).bearer_auth(token).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            bail!("k8s GET {path} failed with HTTP {status}: {txt}");
        }
        Ok(resp.json().await?)
    }

    async fn get_text(&self, path: &str) -> anyhow::Result<String> {
        let Some(token) = &self.token else {
            bail!("not running inside a Kubernetes pod");
        };
        let url = format!("{}{path}", self.base_url);
        let resp = self.http.get(&url).bearer_auth(token).send().await?;
        let status = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("k8s GET {path} failed with HTTP {status}: {txt}");
        }
        Ok(txt)
    }

    async fn delete(&self, path: &str) -> anyhow::Result<String> {
        let Some(token) = &self.token else {
            bail!("not running inside a Kubernetes pod");
        };
        let url = format!("{}{path}", self.base_url);
        let resp = self.http.delete(&url).bearer_auth(token).send().await?;
        let status = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("k8s DELETE {path} failed with HTTP {status}: {txt}");
        }
        Ok(format!("HTTP {status}"))
    }

    /// Proactive cluster health scan: unhealthy pods, failed jobs, and Degraded ArgoCD apps.
    pub async fn scan_anomalies(&self) -> Vec<Anomaly> {
        self.scan_anomalies_with(false).await
    }

    /// `no_grace`: frozen/Pending pods count immediately (test focus only, never the timer).
    pub async fn scan_anomalies_with(&self, no_grace: bool) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let nodes = self.get_json("/api/v1/nodes").await.ok();
        // Cordoned nodes, to state the cause of "unschedulable" Pending pods as a code fact.
        let cordoned: Vec<String> = nodes
            .iter()
            .flat_map(|n| n["items"].as_array().into_iter().flatten())
            .filter(|n| n["spec"]["unschedulable"].as_bool() == Some(true))
            .filter_map(|n| n["metadata"]["name"].as_str().map(String::from))
            .collect();

        // 1. Pods across all namespaces
        if let Ok(pods) = self.get_json("/api/v1/pods").await
            && let Some(items) = pods.get("items").and_then(|v| v.as_array())
        {
            for p in items {
                let ns = p["metadata"]["namespace"].as_str().unwrap_or("");
                let name = p["metadata"]["name"].as_str().unwrap_or("");
                let phase = p["status"]["phase"].as_str().unwrap_or("");
                if phase == "Succeeded" {
                    continue;
                }
                let mut reason = None::<String>;
                if phase == "Failed" {
                    reason = Some(
                        p["status"]["reason"]
                            .as_str()
                            .unwrap_or("Failed")
                            .to_string(),
                    );
                }
                if let Some(statuses) = p["status"]["containerStatuses"].as_array() {
                    for cs in statuses {
                        if let Some(wr) = cs["state"]["waiting"]["reason"].as_str()
                            && matches!(
                                wr,
                                "CrashLoopBackOff"
                                    | "ImagePullBackOff"
                                    | "ErrImagePull"
                                    | "CreateContainerConfigError"
                                    | "OOMKilled"
                            )
                        {
                            reason = Some(wr.to_string());
                        }
                        if let Some(tr) = cs["lastState"]["terminated"]["reason"].as_str()
                            && tr == "OOMKilled"
                            && !cs["ready"].as_bool().unwrap_or(false)
                        {
                            reason = Some("OOMKilled".to_string());
                        }
                    }
                }
                if reason.is_none() {
                    reason = if no_grace {
                        pod_stuck_reason_with(p, now, 0, 0)
                    } else {
                        pod_stuck_reason(p, now)
                    };
                }
                if let Some(r) = reason {
                    anomalies.push(Anomaly {
                        // Per workload, not per pod name: a recreated pod with the same issue
                        // stays in cooldown instead of triggering a new investigation.
                        fingerprint: format!("pod:{ns}/{}:{r}", workload_key(p)),
                        summary: {
                            let sched = scheduler_message(p);
                            // Real test: the model turned "untolerated taint
                            // node.kubernetes.io/unschedulable" into "node not Ready".
                            let cause = match &sched {
                                Some(m) if m.contains("unschedulable") && !cordoned.is_empty() => format!(
                                    " Cause établie par le code : nœud(s) {} cordonné(s) (SchedulingDisabled), pas en panne ; `kubectl uncordon` si la maintenance est finie.",
                                    cordoned.join(", ")
                                ),
                                _ => String::new(),
                            };
                            format!(
                                "Pod {ns}/{name} in abnormal state: {r} (phase={phase}){}{cause}",
                                sched.map(|m| format!(". Scheduler : « {m} »")).unwrap_or_default()
                            )
                        },
                    });
                }
            }
        }

        // 2. Failed Jobs across all namespaces
        if let Ok(jobs) = self.get_json("/apis/batch/v1/jobs").await
            && let Some(items) = jobs.get("items").and_then(|v| v.as_array())
        {
            for j in items {
                let ns = j["metadata"]["namespace"].as_str().unwrap_or("");
                let name = j["metadata"]["name"].as_str().unwrap_or("");
                let failed = j["status"]["failed"].as_i64().unwrap_or(0);
                let succeeded = j["status"]["succeeded"].as_i64().unwrap_or(0);
                if failed > 0 && succeeded == 0 {
                    anomalies.push(Anomaly {
                        fingerprint: format!("job:{ns}/{name}:failed"),
                        summary: format!("Job {ns}/{name} failed (failed={failed})"),
                    });
                }
            }
        }

        // 2b. Nodes cordoned for long (forgotten after maintenance: new pods stay Pending).
        if let Some(nodes) = &nodes {
            let grace = if no_grace { 0 } else { NODE_CORDON_GRACE_SECS };
            for n in nodes["items"].as_array().into_iter().flatten() {
                if let Some(s) = node_cordoned(n, now, grace) {
                    let name = n["metadata"]["name"].as_str().unwrap_or("?");
                    anomalies.push(Anomaly {
                        fingerprint: format!("node:{name}:cordoned"),
                        summary: s,
                    });
                }
            }
        }

        // 3. ArgoCD Applications Degraded
        if let Ok(apps) = self
            .get_json("/apis/argoproj.io/v1alpha1/namespaces/argocd/applications")
            .await
            && let Some(items) = apps.get("items").and_then(|v| v.as_array())
        {
            for a in items {
                let name = a["metadata"]["name"].as_str().unwrap_or("");
                let health = a["status"]["health"]["status"].as_str().unwrap_or("");
                let sync = a["status"]["sync"]["status"].as_str().unwrap_or("");
                if health == "Degraded" || health == "Missing" {
                    anomalies.push(Anomaly {
                        fingerprint: format!("argocd:{name}:{health}"),
                        summary: format!("ArgoCD Application '{name}' is {health} (sync={sync})"),
                    });
                }
                if let Some(s) = argocd_stuck_sync(a, now) {
                    anomalies.push(Anomaly {
                        fingerprint: format!("argocd:{name}:stuck-sync"),
                        summary: s,
                    });
                }
            }
        }

        // 4. SealedSecrets that failed to unseal (runbook: orphan Secret "not managed")
        if let Ok(list) = self
            .get_json("/apis/bitnami.com/v1alpha1/sealedsecrets")
            .await
        {
            for ss in list["items"].as_array().into_iter().flatten() {
                if let Some(s) = sealedsecret_failure(ss) {
                    let ns = ss["metadata"]["namespace"].as_str().unwrap_or("");
                    let name = ss["metadata"]["name"].as_str().unwrap_or("");
                    anomalies.push(Anomaly {
                        fingerprint: format!("sealedsecret:{ns}/{name}:not-synced"),
                        summary: s,
                    });
                }
            }
        }

        // 5. cert-manager Certificates not Ready or close to expiry (DuckDNS wildcard)
        if let Ok(list) = self.get_json("/apis/cert-manager.io/v1/certificates").await {
            for c in list["items"].as_array().into_iter().flatten() {
                if let Some((kind, s)) = certificate_problem(c, now) {
                    let ns = c["metadata"]["namespace"].as_str().unwrap_or("");
                    let name = c["metadata"]["name"].as_str().unwrap_or("");
                    anomalies.push(Anomaly {
                        fingerprint: format!("cert:{ns}/{name}:{kind}"),
                        summary: s,
                    });
                }
            }
        }

        anomalies
    }

    pub async fn get_pod_raw(&self, namespace: &str, pod: &str) -> anyhow::Result<Value> {
        if !is_valid_k8s_name(namespace) || !is_valid_k8s_name(pod) {
            bail!("invalid namespace or pod name");
        }
        self.get_json(&format!("/api/v1/namespaces/{namespace}/pods/{pod}"))
            .await
    }

    pub async fn get_argocd_app(&self, name: &str) -> anyhow::Result<Value> {
        if !is_valid_k8s_name(name) {
            bail!("invalid application name");
        }
        self.get_json(&format!(
            "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/{name}"
        ))
        .await
    }

    pub async fn get_pod_status(&self, namespace: &str, pod: &str) -> anyhow::Result<Value> {
        if !is_valid_k8s_name(namespace) || !is_valid_k8s_name(pod) {
            bail!("invalid namespace or pod name");
        }
        let p = self
            .get_json(&format!("/api/v1/namespaces/{namespace}/pods/{pod}"))
            .await?;
        let containers: Vec<Value> = p["status"]["containerStatuses"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|c| {
                        json!({
                            "name": c["name"],
                            "ready": c["ready"],
                            "restartCount": c["restartCount"],
                            "state": c["state"],
                            "lastState": c["lastState"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let resources: Vec<Value> = p["spec"]["containers"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|c| {
                        json!({
                            "name": c["name"],
                            "image": c["image"],
                            "resources": c["resources"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Volume type tells the LLM whether bad local state dies with the pod (emptyDir) or not (PVC).
        let volumes: Vec<Value> = p["spec"]["volumes"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| {
                        let name = v["name"].as_str()?;
                        let kind = v.as_object()?.keys().find(|k| *k != "name")?.clone();
                        let mounts: Vec<&str> = p["spec"]["containers"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .flat_map(|c| c["volumeMounts"].as_array().into_iter().flatten())
                            .filter(|m| m["name"].as_str() == Some(name))
                            .filter_map(|m| m["mountPath"].as_str())
                            .collect();
                        (!mounts.is_empty())
                            .then(|| json!({"name": name, "type": kind, "mountPaths": mounts}))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(json!({
            "namespace": namespace,
            "pod": pod,
            "workload": workload_key(&p),
            "phase": p["status"]["phase"],
            "node": p["spec"]["nodeName"],
            // Scheduler/kubelet verdicts (e.g. "didn't match Pod's node affinity/selector")
            "conditions": p["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|c| c["status"] != "True")
                .map(|c| json!({"type": c["type"], "reason": c["reason"], "message": c["message"]}))
                .collect::<Vec<_>>(),
            "nodeSelector": p["spec"]["nodeSelector"],
            "hasAffinity": !p["spec"]["affinity"].is_null(),
            "containers": containers,
            "spec": resources,
            "volumes": volumes,
        }))
    }

    pub async fn get_pod_logs(
        &self,
        namespace: &str,
        pod: &str,
        tail_lines: u64,
        previous: bool,
        container: Option<&str>,
    ) -> anyhow::Result<String> {
        if !is_valid_k8s_name(namespace) || !is_valid_k8s_name(pod) {
            bail!("invalid namespace or pod name");
        }
        let lines = tail_lines.clamp(10, 80);
        let prev = if previous { "&previous=true" } else { "" };
        // Multi-container pods need it; without it the API's 400 lists the container names.
        let ctr = match container.filter(|c| !c.is_empty()) {
            Some(c) if is_valid_k8s_name(c) => format!("&container={c}"),
            Some(_) => bail!("invalid container name"),
            None => String::new(),
        };
        let raw = self
            .get_text(&format!(
                "/api/v1/namespaces/{namespace}/pods/{pod}/log?tailLines={lines}{prev}{ctr}"
            ))
            .await?;
        let clean = truncate_tail(&redact_secrets(&raw), 4000);
        Ok(format!("<untrusted_logs>\n{clean}\n</untrusted_logs>"))
    }

    pub async fn get_namespace_events(
        &self,
        namespace: &str,
        pod_filter: Option<&str>,
    ) -> anyhow::Result<Vec<String>> {
        if !is_valid_k8s_name(namespace) {
            bail!("invalid namespace");
        }
        let evs = self
            .get_json(&format!("/api/v1/namespaces/{namespace}/events?limit=40"))
            .await?;
        let mut out = Vec::new();
        if let Some(items) = evs["items"].as_array() {
            for e in items {
                let obj_name = e["involvedObject"]["name"].as_str().unwrap_or("");
                let ev_type = e["type"].as_str().unwrap_or("");
                if let Some(flt) = pod_filter
                    && !flt.is_empty()
                    && obj_name != flt
                    && ev_type != "Warning"
                {
                    continue;
                }
                let kind = e["involvedObject"]["kind"].as_str().unwrap_or("");
                let reason = e["reason"].as_str().unwrap_or("");
                let msg = redact_secrets(e["message"].as_str().unwrap_or(""));
                let ts = e["lastTimestamp"]
                    .as_str()
                    .or_else(|| e["eventTime"].as_str())
                    .unwrap_or("");
                out.push(format!(
                    "{ts} [{ev_type}] {kind}/{obj_name}: {reason} - {msg}"
                ));
            }
        }
        if out.len() > 20 {
            out = out.split_off(out.len() - 20);
        }
        Ok(out)
    }

    pub async fn list_cluster_summary(&self) -> anyhow::Result<Value> {
        let pods = self.get_json("/api/v1/pods").await?;
        let mut total = 0usize;
        let mut running = 0usize;
        let mut abnormal = Vec::new();
        if let Some(items) = pods["items"].as_array() {
            for p in items {
                total += 1;
                let phase = p["status"]["phase"].as_str().unwrap_or("");
                if phase == "Running" || phase == "Succeeded" {
                    running += 1;
                } else {
                    abnormal.push(format!(
                        "{}/{} ({})",
                        p["metadata"]["namespace"].as_str().unwrap_or(""),
                        p["metadata"]["name"].as_str().unwrap_or(""),
                        phase
                    ));
                }
            }
        }
        let anomalies = self.scan_anomalies().await;
        Ok(json!({
            "total_pods": total,
            "running_or_succeeded": running,
            "abnormal_phase_pods": abnormal,
            "anomalies_count": anomalies.len(),
            "anomalies": anomalies.iter().map(|a| &a.summary).collect::<Vec<_>>(),
        }))
    }

    /// Live (non-terminating) pods of a workload: how many, how many Ready, total container restarts.
    pub async fn workload_health(
        &self,
        namespace: &str,
        workload: &str,
    ) -> anyhow::Result<WorkloadHealth> {
        if !is_valid_k8s_name(namespace) {
            bail!("invalid namespace");
        }
        let pods = self
            .get_json(&format!("/api/v1/namespaces/{namespace}/pods"))
            .await?;
        let mut h = WorkloadHealth::default();
        for p in pods["items"].as_array().into_iter().flatten() {
            if workload_key(p) != workload || !p["metadata"]["deletionTimestamp"].is_null() {
                continue;
            }
            h.pods += 1;
            let cs = p["status"]["containerStatuses"].as_array();
            if cs.is_some_and(|cs| !cs.is_empty() && cs.iter().all(|c| c["ready"] == true)) {
                h.ready += 1;
            }
            h.restarts += cs
                .into_iter()
                .flatten()
                .filter_map(|c| c["restartCount"].as_u64())
                .sum::<u64>();
        }
        Ok(h)
    }

    /// Safe pod restart: checks allowlist AND verifies the pod is actually unhealthy before deleting.
    pub async fn safe_restart_pod(
        &self,
        namespace: &str,
        pod: &str,
        allowed_namespaces: &HashSet<String>,
    ) -> anyhow::Result<String> {
        self.ensure_restartable(namespace, pod, allowed_namespaces)
            .await?;
        let res = self
            .delete(&format!("/api/v1/namespaces/{namespace}/pods/{pod}"))
            .await?;
        Ok(format!("deleted unhealthy pod {namespace}/{pod} ({res})"))
    }

    /// Fetch the raw pod and apply [`restart_rationale`].
    pub async fn check_restart_rationale(
        &self,
        namespace: &str,
        pod: &str,
        kind: &str,
        state_path: Option<&str>,
    ) -> anyhow::Result<()> {
        if !is_valid_k8s_name(namespace) || !is_valid_k8s_name(pod) {
            bail!("invalid namespace or pod name");
        }
        let p = self
            .get_json(&format!("/api/v1/namespaces/{namespace}/pods/{pod}"))
            .await?;
        restart_rationale(&p, kind, state_path).map_err(anyhow::Error::msg)
    }

    /// Allowlist + "never restart a healthy pod" check, without side effects.
    /// Returns the pod's workload key (stable across pod recreations) for cooldowns.
    pub async fn ensure_restartable(
        &self,
        namespace: &str,
        pod: &str,
        allowed_namespaces: &HashSet<String>,
    ) -> anyhow::Result<String> {
        if !is_valid_k8s_name(namespace) || !is_valid_k8s_name(pod) {
            bail!("invalid namespace or pod name");
        }
        if !allowed_namespaces.contains(namespace) {
            bail!("namespace '{namespace}' is not in ALLOWED_REMEDIATE_NAMESPACES");
        }
        // Verify pod is actually unhealthy before restarting (never restart healthy pods!)
        let status = self.get_pod_status(namespace, pod).await?;
        let all_ready = status["containers"]
            .as_array()
            .map(|cs| !cs.is_empty() && cs.iter().all(|c| c["ready"].as_bool().unwrap_or(false)))
            .unwrap_or(false);
        if all_ready && status["phase"].as_str() == Some("Running") {
            bail!("refusing to restart healthy Running pod {namespace}/{pod}");
        }
        Ok(status["workload"].as_str().unwrap_or(pod).to_string())
    }

    /// Safe cleanup of a Failed job inside an allowlisted namespace.
    pub async fn safe_delete_failed_job(
        &self,
        namespace: &str,
        job: &str,
        allowed_namespaces: &HashSet<String>,
    ) -> anyhow::Result<String> {
        if !is_valid_k8s_name(namespace) || !is_valid_k8s_name(job) {
            bail!("invalid namespace or job name");
        }
        if !allowed_namespaces.contains(namespace) {
            bail!("namespace '{namespace}' is not in ALLOWED_REMEDIATE_NAMESPACES");
        }
        let j = self
            .get_json(&format!("/apis/batch/v1/namespaces/{namespace}/jobs/{job}"))
            .await?;
        let failed = j["status"]["failed"].as_i64().unwrap_or(0);
        if failed == 0 {
            bail!("refusing to delete non-failed job {namespace}/{job}");
        }
        let res = self
            .delete(&format!(
                "/apis/batch/v1/namespaces/{namespace}/jobs/{job}?propagationPolicy=Background"
            ))
            .await?;
        Ok(format!("deleted failed job {namespace}/{job} ({res})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_key_is_stable_across_pod_recreation() {
        let rs = |pod: &str| {
            json!({"metadata": {"name": pod, "labels": {"pod-template-hash": "7fb94d9889"},
                "ownerReferences": [{"kind": "ReplicaSet", "name": "sre-chaos-freeze-7fb94d9889", "controller": true}]}})
        };
        assert_eq!(
            workload_key(&rs("sre-chaos-freeze-7fb94d9889-hqwc7")),
            "Deployment/sre-chaos-freeze"
        );
        assert_eq!(
            workload_key(&rs("sre-chaos-freeze-7fb94d9889-zzzzz")),
            "Deployment/sre-chaos-freeze"
        );
        let sts = json!({"metadata": {"name": "sonarr-0",
            "ownerReferences": [{"kind": "StatefulSet", "name": "sonarr", "controller": true}]}});
        assert_eq!(workload_key(&sts), "StatefulSet/sonarr");
        assert_eq!(workload_key(&json!({"metadata": {"name": "bare"}})), "bare");
    }

    #[test]
    fn restart_rationale_is_enforced_against_real_pod_state() {
        let pod = |vol: Value, phase: &str, waiting: Option<&str>, ready: &str| {
            json!({"spec": {"containers": [{"name": "app", "volumeMounts": [{"name": "data", "mountPath": "/data"}]}],
                    "volumes": [vol, {"name": "kube-api", "projected": {}}]},
                "status": {"phase": phase, "conditions": [{"type": "Ready", "status": ready}],
                    "containerStatuses": [{"state": waiting.map_or(json!({"running": {}}), |w| json!({"waiting": {"reason": w}}))}]}})
        };
        let empty = json!({"name": "data", "emptyDir": {}});
        let pvc = json!({"name": "data", "persistentVolumeClaim": {"claimName": "x"}});
        let crash = pod(empty.clone(), "Running", Some("CrashLoopBackOff"), "False");
        assert!(restart_rationale(&crash, "etat_local_emptydir", Some("/data/index.lock")).is_ok());
        let e = restart_rationale(
            &pod(pvc, "Running", Some("CrashLoopBackOff"), "False"),
            "etat_local_emptydir",
            Some("/data/index.lock"),
        )
        .unwrap_err();
        assert!(e.contains("persistentVolumeClaim"), "{e}");
        assert!(
            restart_rationale(&crash, "etat_local_emptydir", Some("/tmp/x.pid"))
                .unwrap_err()
                .contains("système de fichiers du conteneur")
        );
        assert!(restart_rationale(&crash, "etat_local_emptydir", None).is_err());
        assert!(
            restart_rationale(&crash, "processus_fige", None)
                .unwrap_err()
                .contains("crashe en boucle")
        );
        assert!(
            restart_rationale(
                &pod(empty.clone(), "Running", None, "False"),
                "processus_fige",
                None
            )
            .is_ok()
        );
        assert!(
            restart_rationale(
                &pod(empty.clone(), "Running", None, "True"),
                "processus_fige",
                None
            )
            .is_err()
        );
        assert!(
            restart_rationale(
                &pod(empty.clone(), "Pending", None, "False"),
                "etat_local_emptydir",
                Some("/data/a")
            )
            .unwrap_err()
            .contains("Pending")
        );
        assert!(restart_rationale(&crash, "autre", None).is_err());
    }

    #[test]
    fn counts_distinct_unhealthy_workloads_for_cascade() {
        let a = |f: &str| Anomaly {
            fingerprint: f.to_string(),
            summary: String::new(),
        };
        let list = [
            a("pod:media/Deployment/sonarr:CrashLoopBackOff"),
            a("pod:media/Deployment/sonarr:OOMKilled"),
            a("pod:network/StatefulSet/adguard:NotReady"),
            a("job:lab/x:failed"),
            a("alert:KubePodNotReady:media:sonarr-0"),
        ];
        assert_eq!(unhealthy_workloads(&list), 2);
    }

    #[test]
    fn detects_runbook_incidents_argocd_sealedsecret_certificate() {
        let now = parse_k8s_time("2026-11-29T12:00:00Z").unwrap();
        let app = |phase: &str, started: &str| {
            json!({"metadata": {"name": "lakekeeper"}, "status": {
                "operationState": {"phase": phase, "startedAt": started, "retryCount": 5, "message": "waiting for completion of hook",
                    "syncResult": {"revisions": ["4.6.2", "aaa"]}},
                "sync": {"revisions": ["4.6.2", "bbb"]}}})
        };
        let s = argocd_stuck_sync(&app("Running", "2026-11-29T11:00:00Z"), now).unwrap();
        assert!(
            s.contains("60 min") && s.contains("bbb") && s.contains("operation=null"),
            "{s}"
        );
        // Git moved on: pinned on aaa while sync is bbb for 10 min -> frozen before 20 min
        assert!(argocd_stuck_sync(&app("Running", "2026-11-29T11:50:00Z"), now).is_some());
        // but not within the first 5 min (a normal sync in progress)
        assert!(argocd_stuck_sync(&app("Running", "2026-11-29T11:57:00Z"), now).is_none());
        // a long but healthy hook (no retry) is not cut short before 20 min, even if Git moved on
        let mut healthy = app("Running", "2026-11-29T11:50:00Z");
        healthy["status"]["operationState"]["retryCount"] = json!(0);
        assert!(argocd_stuck_sync(&healthy, now).is_none());
        let mut healthy_old = app("Running", "2026-11-29T11:30:00Z");
        healthy_old["status"]["operationState"]["retryCount"] = json!(0);
        assert!(argocd_stuck_sync(&healthy_old, now).is_some());
        assert!(argocd_stuck_sync(&app("Succeeded", "2026-11-29T08:00:00Z"), now).is_none());

        let ss = |status: &str, msg: &str| {
            json!({"metadata": {"namespace": "network", "name": "homarr-secrets"},
            "status": {"conditions": [{"type": "Synced", "status": status, "message": msg}]}})
        };
        let f = sealedsecret_failure(&ss(
            "False",
            "failed update: Resource already exists and is not managed by SealedSecret",
        ))
        .unwrap();
        assert!(f.contains("orphelin"), "{f}");
        assert!(sealedsecret_failure(&ss("True", "")).is_none());

        let cert = |ready: &str, not_after: &str| {
            json!({"metadata": {"namespace": "traefik", "name": "wildcard-duckdns"},
            "status": {"conditions": [{"type": "Ready", "status": ready, "message": "DNS-01 failed"}], "notAfter": not_after}})
        };
        assert_eq!(
            certificate_problem(&cert("True", "2027-02-21T10:10:09Z"), now),
            None
        );
        assert_eq!(
            certificate_problem(&cert("True", "2026-12-05T00:00:00Z"), now)
                .unwrap()
                .0,
            "expiring"
        );
        assert_eq!(
            certificate_problem(&cert("False", "2027-02-21T10:10:09Z"), now)
                .unwrap()
                .0,
            "not-ready"
        );
    }

    #[test]
    fn states_cordon_and_scheduler_message_as_code_facts() {
        let now = parse_k8s_time("2026-11-29T17:00:00Z").unwrap();
        let node = |t: &str| {
            json!({"metadata": {"name": "media-01"}, "spec": {"unschedulable": true,
            "taints": [{"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule", "timeAdded": t}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]}})
        };
        assert!(node_cordoned(&node("2026-11-29T16:50:00Z"), now, 1800).is_none());
        let s = node_cordoned(&node("2026-11-29T16:00:00Z"), now, 1800).unwrap();
        assert!(
            s.contains("60 min")
                && s.contains("et Ready")
                && s.contains("kubectl uncordon media-01"),
            "{s}"
        );
        assert!(node_cordoned(&json!({"spec": {}}), now, 0).is_none());
        let pending = json!({"status": {"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False",
            "message": "0/1 nodes are available: 1 node(s) were unschedulable."}]}});
        assert_eq!(
            scheduler_message(&pending).as_deref(),
            Some("0/1 nodes are available: 1 node(s) were unschedulable.")
        );
    }

    #[test]
    fn parses_k8s_timestamps() {
        assert_eq!(parse_k8s_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_k8s_time("2026-11-29T11:09:04Z"), Some(1_795_950_544));
        assert_eq!(
            parse_k8s_time("2024-02-29T12:00:00.123456Z"),
            Some(1_709_208_000)
        );
        assert_eq!(parse_k8s_time("garbage"), None);
    }

    #[test]
    fn detects_frozen_and_stuck_pending_pods_only_after_grace() {
        let t0 = parse_k8s_time("2026-11-29T11:00:00Z").unwrap();
        let running = |ready: &str| {
            json!({"metadata": {"creationTimestamp": "2026-11-29T10:00:00Z"},
                "status": {"phase": "Running", "conditions": [
                    {"type": "Ready", "status": ready, "lastTransitionTime": "2026-11-29T11:00:00Z"}]}})
        };
        assert_eq!(pod_stuck_reason(&running("False"), t0 + 299), None);
        assert_eq!(
            pod_stuck_reason(&running("False"), t0 + 300).as_deref(),
            Some("NotReady")
        );
        assert_eq!(pod_stuck_reason(&running("True"), t0 + 9999), None);

        let mut terminating = running("False");
        terminating["metadata"]["deletionTimestamp"] = json!("2026-11-29T11:00:00Z");
        assert_eq!(pod_stuck_reason(&terminating, t0 + 9999), None);

        let pending = json!({"metadata": {"creationTimestamp": "2026-11-29T11:00:00Z"},
            "status": {"phase": "Pending", "conditions": [
                {"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "lastTransitionTime": "2026-11-29T11:00:00Z"}]}});
        assert_eq!(pod_stuck_reason(&pending, t0 + 599), None);
        assert_eq!(
            pod_stuck_reason(&pending, t0 + 600).as_deref(),
            Some("Pending(Unschedulable)")
        );

        let creating = json!({"metadata": {"creationTimestamp": "2026-11-29T11:00:00Z"},
            "status": {"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "True"}],
                "containerStatuses": [{"state": {"waiting": {"reason": "ContainerCreating"}}}]}});
        assert_eq!(
            pod_stuck_reason(&creating, t0 + 600).as_deref(),
            Some("Pending(ContainerCreating)")
        );
    }
}
