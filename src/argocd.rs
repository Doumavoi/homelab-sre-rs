//! Minimal ArgoCD API client for the `homelab-sre` local account (get + sync only).
//! Used instead of a Kubernetes patch on Applications, which would be cluster-admin
//! equivalent (spec.source could be pointed anywhere).
use anyhow::{Context, bail};
use reqwest::Client;
use reqwest::header::CONTENT_TYPE;
use serde_json::json;
use std::time::Duration;

#[derive(Clone)]
pub struct ArgoClient {
    http: Client,
    url: String,
    token: String,
}

impl ArgoClient {
    pub fn new(url: &str, token: String) -> anyhow::Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .context("failed to build ArgoCD HTTP client")?;
        Ok(Self {
            http,
            url: url.trim_end_matches('/').to_string(),
            token,
        })
    }

    /// Runbook procedure (incident 2026-11-14): cancel the operation pinned on an old
    /// revision, then sync again so ArgoCD takes the latest revision.
    pub async fn unstick(&self, app: &str) -> anyhow::Result<String> {
        let base = format!("{}/api/v1/applications/{app}", self.url);
        let r = self
            .http
            .delete(format!("{base}/operation"))
            .bearer_auth(&self.token)
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await?;
        let term = r.status();
        let body = r.text().await.unwrap_or_default();
        if !term.is_success() && !body.contains("No operation is in progress") {
            bail!(
                "terminate-op HTTP {term}: {}",
                body.chars().take(200).collect::<String>()
            );
        }
        // The terminated operation takes a few seconds to stop: retry the sync meanwhile.
        for attempt in 0..8 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let r = self
                .http
                .post(format!("{base}/sync"))
                .bearer_auth(&self.token)
                .json(&json!({ "prune": false }))
                .send()
                .await?;
            let status = r.status();
            let body = r.text().await.unwrap_or_default();
            if status.is_success() {
                return Ok(format!(
                    "opération annulée puis synchro relancée sur la dernière révision ({}s)",
                    (attempt + 1) * 5
                ));
            }
            if !body.contains("another operation is already in progress") {
                bail!(
                    "sync HTTP {status}: {}",
                    body.chars().take(200).collect::<String>()
                );
            }
        }
        bail!(
            "opération annulée mais la synchro n'a pas pu repartir (une opération est toujours en cours après 40s)"
        )
    }
}
