use crate::k8s::Anomaly;
use crate::redact::{redact_secrets, truncate_tail};
use anyhow::{Context, bail};
use reqwest::Client;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Alertmanager alert (API v2 or webhook payload, same labels/annotations shape) -> Anomaly.
/// Shared by the heartbeat and the webhook so both claim the same cooldown fingerprint.
pub fn alert_to_anomaly(a: &Value) -> Option<Anomaly> {
    let name = a["labels"]["alertname"].as_str().unwrap_or("");
    if name.is_empty() || name == "Watchdog" || name == "InfoInhibitor" {
        return None;
    }
    let ns = a["labels"]["namespace"].as_str();
    let pod = a["labels"]["pod"].as_str();
    let sev = a["labels"]["severity"].as_str().unwrap_or("warning");
    let desc = a["annotations"]["summary"]
        .as_str()
        .or_else(|| a["annotations"]["description"].as_str())
        .unwrap_or("");
    Some(Anomaly {
        fingerprint: format!("alert:{name}:{}:{}", ns.unwrap_or(""), pod.unwrap_or("")),
        summary: format!(
            "Alertmanager [{sev}] {name} (ns={} pod={}): {}",
            ns.unwrap_or("-"),
            pod.unwrap_or("-"),
            redact_secrets(desc)
        ),
    })
}

#[derive(Clone)]
pub struct ObsClient {
    http: Client,
    prometheus_url: String,
    alertmanager_url: String,
    loki_url: String,
    discord_webhook_url: Option<String>,
    discord_critical_webhook_url: Option<String>,
}

impl ObsClient {
    pub fn new(
        prometheus_url: String,
        alertmanager_url: String,
        loki_url: String,
        discord_webhook_url: Option<String>,
        discord_critical_webhook_url: Option<String>,
    ) -> anyhow::Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("failed to build observability HTTP client")?;
        Ok(Self {
            http,
            prometheus_url: prometheus_url.trim_end_matches('/').to_string(),
            alertmanager_url: alertmanager_url.trim_end_matches('/').to_string(),
            loki_url: loki_url.trim_end_matches('/').to_string(),
            discord_webhook_url,
            discord_critical_webhook_url,
        })
    }

    pub async fn query_prometheus(&self, promql: &str) -> anyhow::Result<Value> {
        let resp = self
            .http
            .get(format!("{}/api/v1/query", self.prometheus_url))
            .query(&[("query", promql)])
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("prometheus query failed: HTTP {}", resp.status());
        }
        let body: Value = resp.json().await?;
        let mut results = Vec::new();
        if let Some(arr) = body["data"]["result"].as_array() {
            for item in arr.iter().take(20) {
                results.push(json!({
                    "metric": item["metric"],
                    "value": item["value"][1],
                }));
            }
        }
        Ok(json!({ "query": promql, "results": results }))
    }

    /// Fetch active Alertmanager alerts (excluding Watchdog).
    pub async fn fetch_firing_alerts(&self) -> Vec<Anomaly> {
        let mut out = Vec::new();
        let Ok(resp) = self
            .http
            .get(format!(
                "{}/api/v2/alerts?active=true&silenced=false&inhibited=false",
                self.alertmanager_url
            ))
            .send()
            .await
        else {
            return out;
        };
        let Ok(arr) = resp.json::<Vec<Value>>().await else {
            return out;
        };
        for a in arr {
            out.extend(alert_to_anomaly(&a));
        }
        out
    }

    /// Proactive infrastructure checks via Prometheus (disk > 90%, SMART failure).
    pub async fn scan_infra_anomalies(&self) -> Vec<Anomaly> {
        let mut out = Vec::new();

        // Disk > 90% on real host mounts
        if let Ok(res) = self
            .query_prometheus(
                r#"100 * (1 - node_filesystem_avail_bytes{mountpoint=~"/|/mnt/disk1|/mnt/disk2"} / node_filesystem_size_bytes{mountpoint=~"/|/mnt/disk1|/mnt/disk2"})"#,
            )
            .await
            && let Some(items) = res["results"].as_array()
        {
            for it in items {
                let mp = it["metric"]["mountpoint"].as_str().unwrap_or("");
                let pct = it["value"]
                    .as_str()
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(0.0);
                if pct >= 90.0 {
                    out.push(Anomaly {
                        fingerprint: format!("disk:{mp}:high"),
                        summary: format!("Disk {mp} usage critical: {pct:.1}%"),
                    });
                }
            }
        }

        // SMART failure (smartctl_device_smart_status == 0)
        if let Ok(res) = self
            .query_prometheus("smartctl_device_smart_status == 0")
            .await
            && let Some(items) = res["results"].as_array()
        {
            for it in items {
                let dev = it["metric"]["device"].as_str().unwrap_or("unknown");
                out.push(Anomaly {
                    fingerprint: format!("smart:{dev}:fail"),
                    summary: format!("SMART health check FAILED on /dev/{dev}"),
                });
            }
        }

        out
    }

    pub async fn query_loki(&self, logql: &str, minutes: u64) -> anyhow::Result<String> {
        let mins = minutes.clamp(1, 60);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let start_ns = now_ns.saturating_sub((mins as u128) * 60 * 1_000_000_000);
        let resp = self
            .http
            .get(format!("{}/loki/api/v1/query_range", self.loki_url))
            .query(&[
                ("query", logql),
                ("limit", "40"),
                ("direction", "backward"),
                ("start", &start_ns.to_string()),
                ("end", &now_ns.to_string()),
            ])
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("loki query failed: HTTP {}", resp.status());
        }
        let body: Value = resp.json().await?;
        let mut lines = Vec::new();
        if let Some(streams) = body["data"]["result"].as_array() {
            for s in streams {
                if let Some(vals) = s["values"].as_array() {
                    for pair in vals {
                        if let Some(line) = pair[1].as_str() {
                            lines.push(redact_secrets(line));
                        }
                    }
                }
            }
        }
        lines.reverse();
        let joined = truncate_tail(&lines.join("\n"), 3500);
        Ok(format!("<untrusted_logs>\n{joined}\n</untrusted_logs>"))
    }

    pub async fn send_discord_embed(
        &self,
        severity: &str,
        title: &str,
        description: &str,
        action_taken: &str,
        next_step: &str,
    ) -> anyhow::Result<bool> {
        let is_crit = matches!(severity.to_ascii_lowercase().as_str(), "critical" | "error");
        let target_url = if is_crit {
            self.discord_critical_webhook_url
                .as_ref()
                .or(self.discord_webhook_url.as_ref())
        } else {
            self.discord_webhook_url
                .as_ref()
                .or(self.discord_critical_webhook_url.as_ref())
        };
        let Some(url) = target_url else {
            return Ok(false);
        };
        let color = match severity.to_ascii_lowercase().as_str() {
            "critical" | "error" => 0xE74C3C, // red
            "warning" => 0xF39C12,            // orange
            "resolved" | "ok" => 0x2ECC71,    // green
            _ => 0x3498DB,                    // blue
        };
        let payload = json!({
            "username": "homelab-sre (Qwen3.5-9B)",
            "embeds": [{
                "title": redact_secrets(title).chars().take(240).collect::<String>(),
                "description": redact_secrets(description).chars().take(1800).collect::<String>(),
                "color": color,
                "fields": [
                    {
                        "name": "Action effectuée",
                        "value": redact_secrets(if action_taken.is_empty() { "Aucune (lecture seule)" } else { action_taken }).chars().take(1000).collect::<String>(),
                        "inline": false
                    },
                    {
                        "name": "Suite / GitOps",
                        "value": redact_secrets(if next_step.is_empty() { "RAS" } else { next_step }).chars().take(1000).collect::<String>(),
                        "inline": false
                    }
                ]
            }]
        });
        let resp = self.http.post(url).json(&payload).send().await?;
        if !resp.status().is_success() {
            bail!("discord webhook failed: HTTP {}", resp.status());
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_and_api_alerts_share_fingerprint_and_are_redacted() {
        // Webhook payload alert (has "status") vs Alertmanager API v2 alert (no "status" string).
        let webhook = json!({"status": "firing", "labels": {"alertname": "KubePodCrashLooping", "namespace": "media", "pod": "sonarr-0", "severity": "warning"},
            "annotations": {"summary": "crash token=abcdef123456"}});
        let api = json!({"labels": {"alertname": "KubePodCrashLooping", "namespace": "media", "pod": "sonarr-0"},
            "annotations": {"description": "other text"}});
        let a = alert_to_anomaly(&webhook).unwrap();
        assert_eq!(a.fingerprint, alert_to_anomaly(&api).unwrap().fingerprint);
        assert!(!a.summary.contains("abcdef123456"));
        assert!(alert_to_anomaly(&json!({"labels": {"alertname": "Watchdog"}})).is_none());
    }
}
