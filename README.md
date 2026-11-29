# homelab-sre-rs

Lightweight autonomous SRE daemon in Rust designed for single-node homelab Kubernetes clusters (k3s), backed by a local OpenAI-compatible LLM (`llama-server` / `Qwen3.5-9B`).

## Features

- **Proactive heartbeat** (default every 15 min): scans unhealthy pods (crash loops, image pull errors, OOM, frozen Running-but-NotReady > 5 min, stuck Pending > 10 min), failed jobs, `Degraded`/`Missing` ArgoCD applications, firing Alertmanager alerts, and node disk/SMART Prometheus metrics. **Zero LLM/GPU calls when the cluster is healthy.**
- **Reactive Alertmanager webhook** (`POST /webhook/alertmanager`): investigates firing alerts immediately (sharing the heartbeat cooldown, so each alert is investigated once per `ALERT_COOLDOWN_SECS`) using typed tools, records the incident in embedded `redb`, and posts a structured report to Discord.
- **On-demand diagnostics** (`POST /ask`): run an ad-hoc investigation with optional Discord notification.
- **Strict safety guardrails**:
  - Designed for read-only cluster RBAC with **no access to Kubernetes Secrets**.
  - Bounded remediations (`restart_pod`, `delete_failed_job`) limited to an explicit namespace allowlist, refusing healthy pods (checked before any quota is spent), enforcing a persistent per-pod cooldown (default 2 h) and global hourly cap (default 3/h) stored in `redb`.
  - Secret/token redaction + `<untrusted_logs>` wrapping before feeding logs to the LLM.
  - Duplicate tool-call loop protection and guaranteed final JSON synthesis turn.
  - Single-flight GPU semaphore so concurrent triggers never flood a single local GPU.
- **Alertmanager-native Discord routing**: reads `discord-warning` and `discord-critical` webhooks directly from a read-only mounted `alertmanager.yaml` (`ALERTMANAGER_CONFIG_PATH`), routing `critical`/`error` reports to `#critical` and all other severities to `#warning`.

## HTTP Endpoints

| Method & Path | Description |
|---|---|
| `GET /healthz`, `GET /readyz` | Liveness and readiness probes (`200 ok`) |
| `GET /status` | JSON status, counters, and last 10 incidents stored in `redb` |
| `GET /metrics` | Prometheus metrics (`homelab_sre_*`) |
| `POST /webhook/alertmanager` | Alertmanager webhook receiver |
| `POST /ask` | Manual investigation (`{"prompt": "...", "notify_discord": false}`) |

## Tools Exposed to the LLM

1. `list_cluster_summary`
2. `get_pod_status`
3. `get_pod_logs` (current or `previous: true`, optional `container` for multi-container pods)
4. `get_namespace_events`
5. `query_prometheus`
6. `query_loki`
7. `read_incidents_runbook`
8. `restart_pod` (guarded)
9. `delete_failed_job` (guarded)
10. `unstick_argocd_sync` (guarded, needs `ARGOCD_TOKEN`)
11. `propose_memory_limit_pr` (needs `GITHUB_TOKEN`): OOM verified in code, one-line edit of the app values.yaml found via its ArgoCD Application, limit x2 capped at 4Gi, PR on a `sre/*` branch (never main)
12. `open_git_issue` (needs `GITHUB_TOKEN`): one issue per app for definition bugs without a safe automatic fix

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDR` | `0.0.0.0:8080` | HTTP bind address |
| `LLM_URL` | `http://llama-server.network.svc.cluster.local:8080` | OpenAI-compatible LLM base URL |
| `LLM_MODEL` | `qwen3.5-9b` | Model alias sent to `/v1/chat/completions` |
| `PROMETHEUS_URL` | `http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090` | Prometheus base URL |
| `ALERTMANAGER_URL` | `http://alertmanager-operated.monitoring.svc.cluster.local:9093` | Alertmanager base URL |
| `LOKI_URL` | `http://loki-gateway.monitoring.svc.cluster.local:80` | Loki gateway URL |
| `ALERTMANAGER_CONFIG_PATH` | *(unset)* | Path to read-only `alertmanager.yaml` to extract `discord-warning` and `discord-critical` webhooks |
| `DISCORD_WEBHOOK_URL` | *(unset)* | Fallback default (`#warning`) Discord webhook URL |
| `DISCORD_CRITICAL_WEBHOOK_URL` | *(unset)* | Fallback `#critical` Discord webhook URL |
| `HEARTBEAT_INTERVAL_SECS` | `900` | Proactive scan interval in seconds |
| `AUTO_REMEDIATE` | `true` | Enable/disable bounded remediations |
| `ALLOWED_REMEDIATE_NAMESPACES` | `media,network,lab,monitoring` | Comma-separated namespaces allowed for remediation |
| `POD_RESTART_COOLDOWN_SECS` | `7200` | Minimum seconds between restarts of the same pod |
| `ALERT_COOLDOWN_SECS` | `3600` | Minimum seconds between LLM investigations for the same anomaly fingerprint |
| `MAX_GLOBAL_RESTARTS_PER_HOUR` | `3` | Maximum pod restarts per rolling hour across the cluster |
| `VERIFY_WINDOW_SECS` | `180` | Max wait for a restarted workload to be healthy (stops early when stable or crashed again) |
| `DNS_PROBE_SERVER` | `192.168.1.18:53` | DNS server probed each heartbeat (resolves cloudflare.com) |
| `ARGOCD_URL` | `http://argocd-server.argocd.svc.cluster.local` | ArgoCD API (insecure HTTP in-cluster) |
| `ARGOCD_TOKEN` | *(unset)* | API key of the `homelab-sre` local account (get + sync); enables `unstick_argocd_sync` |
| `GITHUB_TOKEN` | *(unset)* | Fine-grained token (homelab repo: contents, pull requests, issues) |
| `GITHUB_REPO` | `Doumavoi/homelab` | GitOps repository |
| `NO_AUTO_RESTART` | `network/adguard,network/authelia,network/authelia-redis,network/scale2zero,network/llama-server,monitoring/homelab-sre` | Critical workloads (`ns/name`) never restarted automatically, only reported |
| `CASCADE_THRESHOLD` | `4` | Distinct unhealthy workloads at once that block all restarts (probable shared cause) |
| `STATE_DB_PATH` | `/data/state.redb` | Embedded `redb` database path |
| `RUNBOOK_PATH` | *(unset)* | Optional path to local incidents runbook Markdown file |
| `RUST_LOG` | `info` | `tracing_subscriber` filter |

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Container images are built and published automatically to `ghcr.io/doumavoi/homelab-sre-rs:main` on every push to `main`.
