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

fn is_valid_k8s_name(s: &str) -> bool {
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
        let mut anomalies = Vec::new();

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
                if let Some(r) = reason {
                    anomalies.push(Anomaly {
                        fingerprint: format!("pod:{ns}/{name}:{r}"),
                        summary: format!("Pod {ns}/{name} in abnormal state: {r} (phase={phase})"),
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
            }
        }

        anomalies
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
        Ok(json!({
            "namespace": namespace,
            "pod": pod,
            "phase": p["status"]["phase"],
            "node": p["spec"]["nodeName"],
            "containers": containers,
            "spec": resources,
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

    /// Allowlist + "never restart a healthy pod" check, without side effects.
    pub async fn ensure_restartable(
        &self,
        namespace: &str,
        pod: &str,
        allowed_namespaces: &HashSet<String>,
    ) -> anyhow::Result<()> {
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
        Ok(())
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
