use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct SreMetrics {
    pub heartbeats_total: AtomicU64,
    pub anomalies_detected_total: AtomicU64,
    pub webhooks_received_total: AtomicU64,
    pub llm_invocations_total: AtomicU64,
    pub llm_errors_total: AtomicU64,
    pub tool_calls_total: AtomicU64,
    pub remediations_total: AtomicU64,
    pub remediations_verified_total: AtomicU64,
    pub remediations_failed_total: AtomicU64,
    pub discord_notifications_total: AtomicU64,
    pub cluster_healthy: AtomicU64,
}

impl SreMetrics {
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1024);
        let items: &[(&str, &str, &str, u64)] = &[
            (
                "homelab_sre_heartbeats_total",
                "counter",
                "Proactive cluster health heartbeat checks executed.",
                self.heartbeats_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_anomalies_detected_total",
                "counter",
                "Anomalies detected during heartbeats.",
                self.anomalies_detected_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_webhooks_received_total",
                "counter",
                "Alertmanager webhooks received.",
                self.webhooks_received_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_llm_invocations_total",
                "counter",
                "Autonomous LLM investigation runs completed.",
                self.llm_invocations_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_llm_errors_total",
                "counter",
                "LLM inference errors.",
                self.llm_errors_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_tool_calls_total",
                "counter",
                "Tool calls executed by the autonomous SRE agent.",
                self.tool_calls_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_remediations_total",
                "counter",
                "Safe autonomous remediations executed (pod restarts / failed job cleanups).",
                self.remediations_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_remediations_verified_total",
                "counter",
                "Pod restarts whose workload was verified healthy afterwards.",
                self.remediations_verified_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_remediations_failed_total",
                "counter",
                "Pod restarts after which the workload was still unhealthy (escalated as critical).",
                self.remediations_failed_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_discord_notifications_total",
                "counter",
                "Diagnostic reports sent to Discord.",
                self.discord_notifications_total.load(Ordering::Relaxed),
            ),
            (
                "homelab_sre_cluster_healthy",
                "gauge",
                "1 if the last heartbeat saw zero anomalies, 0 otherwise.",
                self.cluster_healthy.load(Ordering::Relaxed),
            ),
        ];
        for (name, ty, help, val) in items {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} {ty}");
            let _ = writeln!(out, "{name} {val}");
        }
        out
    }
}
