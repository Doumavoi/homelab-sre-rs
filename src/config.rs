use std::collections::HashSet;
use std::env;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen_addr: String,
    pub llm_url: String,
    pub llm_model: String,
    pub prometheus_url: String,
    pub alertmanager_url: String,
    pub loki_url: String,
    pub discord_webhook_url: Option<String>,
    pub heartbeat_interval_secs: u64,
    pub auto_remediate: bool,
    pub allowed_remediate_namespaces: HashSet<String>,
    pub pod_restart_cooldown_secs: u64,
    pub alert_cooldown_secs: u64,
    pub max_global_restarts_per_hour: usize,
    pub state_db_path: String,
    pub runbook_path: Option<String>,
}

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_u64(key: &str, default: u64) -> u64 {
    env_opt(key)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    env_opt(key)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Self {
        let allowed_raw = env_or(
            "ALLOWED_REMEDIATE_NAMESPACES",
            "media,network,lab,monitoring",
        );
        let allowed_remediate_namespaces = allowed_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            listen_addr: env_or("LISTEN_ADDR", "0.0.0.0:8080"),
            llm_url: env_or(
                "LLM_URL",
                "http://llama-server.network.svc.cluster.local:8080",
            ),
            llm_model: env_or("LLM_MODEL", "qwen3.5-9b"),
            prometheus_url: env_or(
                "PROMETHEUS_URL",
                "http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090",
            ),
            alertmanager_url: env_or(
                "ALERTMANAGER_URL",
                "http://alertmanager-operated.monitoring.svc.cluster.local:9093",
            ),
            loki_url: env_or(
                "LOKI_URL",
                "http://loki-gateway.monitoring.svc.cluster.local:80",
            ),
            discord_webhook_url: env_opt("DISCORD_WEBHOOK_URL"),
            heartbeat_interval_secs: env_u64("HEARTBEAT_INTERVAL_SECS", 900),
            auto_remediate: env_bool("AUTO_REMEDIATE", true),
            allowed_remediate_namespaces,
            pod_restart_cooldown_secs: env_u64("POD_RESTART_COOLDOWN_SECS", 7200),
            alert_cooldown_secs: env_u64("ALERT_COOLDOWN_SECS", 3600),
            max_global_restarts_per_hour: env_u64("MAX_GLOBAL_RESTARTS_PER_HOUR", 3) as usize,
            state_db_path: env_or("STATE_DB_PATH", "/data/state.redb"),
            runbook_path: env_opt("RUNBOOK_PATH"),
        }
    }
}
