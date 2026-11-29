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
    pub discord_critical_webhook_url: Option<String>,
    pub heartbeat_interval_secs: u64,
    pub auto_remediate: bool,
    pub allowed_remediate_namespaces: HashSet<String>,
    /// "ns/workload-name" never restarted automatically (critical singletons): reported only.
    pub no_auto_restart: HashSet<String>,
    pub pod_restart_cooldown_secs: u64,
    pub alert_cooldown_secs: u64,
    pub max_global_restarts_per_hour: usize,
    /// This many distinct unhealthy workloads at once = probable common cause: restarts blocked.
    pub cascade_threshold: usize,
    /// Max wait for a restarted workload to become healthy (slow starters: DB, Kafka...).
    pub verify_window_secs: u64,
    /// DNS server probed each heartbeat (AdGuard, DNS of the LAN and the tailnet).
    pub dns_probe_server: String,
    /// ArgoCD API (local account homelab-sre, get + sync) to unstick frozen syncs.
    pub argocd_url: String,
    pub argocd_token: Option<String>,
    /// GitHub fine-grained token (homelab repo: contents, pulls, issues) for GitOps fixes.
    pub github_token: Option<String>,
    pub github_repo: String,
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

        let (am_warn, am_crit) = env_opt("ALERTMANAGER_CONFIG_PATH")
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|raw| extract_alertmanager_discord_webhooks(&raw))
            .unwrap_or((None, None));

        let discord_webhook_url = am_warn.or_else(|| env_opt("DISCORD_WEBHOOK_URL"));
        let discord_critical_webhook_url =
            am_crit.or_else(|| env_opt("DISCORD_CRITICAL_WEBHOOK_URL"));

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
            discord_webhook_url,
            discord_critical_webhook_url,
            heartbeat_interval_secs: env_u64("HEARTBEAT_INTERVAL_SECS", 900),
            auto_remediate: env_bool("AUTO_REMEDIATE", true),
            allowed_remediate_namespaces,
            no_auto_restart: env_or(
                "NO_AUTO_RESTART",
                "network/adguard,network/authelia,network/authelia-redis,network/scale2zero,network/llama-server,monitoring/homelab-sre",
            )
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
            pod_restart_cooldown_secs: env_u64("POD_RESTART_COOLDOWN_SECS", 7200),
            alert_cooldown_secs: env_u64("ALERT_COOLDOWN_SECS", 3600),
            max_global_restarts_per_hour: env_u64("MAX_GLOBAL_RESTARTS_PER_HOUR", 3) as usize,
            cascade_threshold: env_u64("CASCADE_THRESHOLD", 4) as usize,
            verify_window_secs: env_u64("VERIFY_WINDOW_SECS", 180),
            dns_probe_server: env_or("DNS_PROBE_SERVER", "192.168.1.18:53"),
            argocd_url: env_or(
                "ARGOCD_URL",
                "http://argocd-server.argocd.svc.cluster.local",
            ),
            argocd_token: env_opt("ARGOCD_TOKEN"),
            github_token: env_opt("GITHUB_TOKEN"),
            github_repo: env_or("GITHUB_REPO", "Doumavoi/homelab"),
            state_db_path: env_or("STATE_DB_PATH", "/data/state.redb"),
            runbook_path: env_opt("RUNBOOK_PATH"),
        }
    }
}

/// Parse `discord-warning` and `discord-critical` webhook URLs directly from Alertmanager's YAML.
fn extract_alertmanager_discord_webhooks(yaml: &str) -> (Option<String>, Option<String>) {
    let mut current_receiver = "";
    let mut warning = None;
    let mut critical = None;
    for raw_line in yaml.lines() {
        let line = raw_line.trim();
        if let Some(name) = line.strip_prefix("- name:") {
            current_receiver = name.trim().trim_matches(['"', '\'']);
        } else if let Some(url) = line
            .strip_prefix("- webhook_url:")
            .or_else(|| line.strip_prefix("webhook_url:"))
        {
            let clean = url.trim().trim_matches(['"', '\'']).to_string();
            if clean.starts_with("https://discord") {
                match current_receiver {
                    "discord-warning" => warning = Some(clean),
                    "discord-critical" => critical = Some(clean),
                    _ => {}
                }
            }
        }
    }
    (warning, critical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_discord_webhooks_from_alertmanager_yaml() {
        let sample = r#"
receivers:
  - name: discord-critical
    discord_configs:
      - webhook_url: https://discord.com/api/webhooks/111/crit
  - name: discord-warning
    discord_configs:
      - webhook_url: https://discord.com/api/webhooks/222/warn
"#;
        let (w, c) = extract_alertmanager_discord_webhooks(sample);
        assert_eq!(
            w.as_deref(),
            Some("https://discord.com/api/webhooks/222/warn")
        );
        assert_eq!(
            c.as_deref(),
            Some("https://discord.com/api/webhooks/111/crit")
        );
    }
}
