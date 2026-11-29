//! GitOps fixes proposed to the human: a deterministic one-line YAML edit pushed on a `sre/*`
//! branch with a pull request, or an issue when no safe edit exists. Never pushes to main.
use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Client;
use serde_json::{Value, json};
use std::time::Duration;

/// Max memory limit the agent may propose (anything bigger needs a human decision).
const MEMORY_CAP_MI: u64 = 4096;

/// Replace the scalar at `path` (nested mapping keys, no sequences) in a YAML document,
/// editing only that line so comments and layout survive. Returns (new document, old value).
pub fn set_scalar(doc: &str, path: &[&str], new_value: &str) -> Result<(String, String), String> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut hit: Option<(usize, String)> = None;
    let lines: Vec<&str> = doc.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("- ") {
            continue;
        }
        let indent = line.len() - trimmed.len();
        let Some((key, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        while stack.last().is_some_and(|(ind, _)| *ind >= indent) {
            stack.pop();
        }
        stack.push((indent, key));
        let at_path = stack.len() == path.len() && stack.iter().zip(path).all(|((_, k), p)| k == p);
        let value = rest.split(" #").next().unwrap_or("").trim();
        if at_path && !value.is_empty() {
            if hit.is_some() {
                return Err(format!("chemin {} présent plusieurs fois", path.join(".")));
            }
            hit = Some((i, value.trim_matches(|c| c == '"' || c == '\'').to_string()));
        }
    }
    let (i, old) =
        hit.ok_or_else(|| format!("chemin {} introuvable dans le fichier", path.join(".")))?;
    let line = lines[i];
    let colon = line.find(':').unwrap_or(0);
    let comment = line[colon..]
        .find(" #")
        .map(|c| &line[colon + c..])
        .unwrap_or("");
    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    out[i] = format!("{}: {new_value}{comment}", &line[..colon]);
    Ok((out.join("\n"), old))
}

/// Repo path of the values file an ArgoCD Application renders (`$values/apps/media/x/values.yaml`).
pub fn values_file_path(app: &Value) -> Option<String> {
    app["spec"]["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(std::iter::once(&app["spec"]["source"]))
        .flat_map(|s| s["helm"]["valueFiles"].as_array().into_iter().flatten())
        .filter_map(|f| f.as_str()?.strip_prefix("$values/"))
        .find(|p| p.starts_with("apps/") && p.ends_with("values.yaml") && !p.contains(".."))
        .map(String::from)
}

/// "512Mi" / "1Gi" / "1.5Gi" -> MiB. Other units are refused (left to a human).
pub fn parse_mi(v: &str) -> Option<u64> {
    let v = v.trim();
    if let Some(n) = v.strip_suffix("Gi") {
        return n.parse::<f64>().ok().map(|g| (g * 1024.0).round() as u64);
    }
    v.strip_suffix("Mi")?.parse::<u64>().ok()
}

pub fn format_mi(mi: u64) -> String {
    if mi.is_multiple_of(1024) {
        format!("{}Gi", mi / 1024)
    } else {
        format!("{mi}Mi")
    }
}

/// OOM fix: double the limit, capped at MEMORY_CAP_MI; None if it cannot grow.
pub fn raised_memory_limit(old: &str) -> Option<String> {
    let old_mi = parse_mi(old)?;
    let new_mi = (old_mi * 2).min(MEMORY_CAP_MI);
    (new_mi > old_mi).then(|| format_mi(new_mi))
}

#[derive(Clone)]
pub struct GithubClient {
    http: Client,
    repo: String,
    token: String,
}

impl GithubClient {
    pub fn new(repo: &str, token: String) -> anyhow::Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("homelab-sre")
            .build()
            .context("failed to build GitHub HTTP client")?;
        Ok(Self {
            http,
            repo: repo.to_string(),
            token,
        })
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<Value> {
        let mut req = self
            .http
            .request(
                method,
                format!("https://api.github.com/repos/{}{path}", self.repo),
            )
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!(
                "GitHub {path} HTTP {status}: {}",
                v["message"].as_str().unwrap_or("")
            );
        }
        Ok(v)
    }

    /// Open PR whose head is `branch`, if any (one fix in flight per app/container).
    pub async fn open_pr_for(&self, branch: &str) -> anyhow::Result<Option<String>> {
        let owner = self.repo.split('/').next().unwrap_or("");
        let prs = self
            .call(
                reqwest::Method::GET,
                &format!("/pulls?state=open&head={owner}:{branch}"),
                None,
            )
            .await?;
        Ok(prs[0]["html_url"].as_str().map(String::from))
    }

    /// (content, blob sha) of a file on main.
    pub async fn get_file(&self, path: &str) -> anyhow::Result<(String, String)> {
        let f = self
            .call(
                reqwest::Method::GET,
                &format!("/contents/{path}?ref=main"),
                None,
            )
            .await?;
        let raw = f["content"].as_str().unwrap_or("").replace('\n', "");
        let content = String::from_utf8(B64.decode(raw)?)?;
        Ok((content, f["sha"].as_str().unwrap_or("").to_string()))
    }

    /// Branch off main, commit the new file content, open a PR. Returns the PR URL.
    pub async fn open_pr(
        &self,
        branch: &str,
        path: &str,
        content: &str,
        file_sha: &str,
        title: &str,
        body: &str,
    ) -> anyhow::Result<String> {
        let main = self
            .call(reqwest::Method::GET, "/git/ref/heads/main", None)
            .await?;
        let base_sha = main["object"]["sha"].as_str().unwrap_or("");
        // A leftover branch from a closed PR is reused (its old content is overwritten).
        let _ = self
            .call(
                reqwest::Method::POST,
                "/git/refs",
                Some(json!({ "ref": format!("refs/heads/{branch}"), "sha": base_sha })),
            )
            .await;
        self.call(
            reqwest::Method::PUT,
            &format!("/contents/{path}"),
            Some(json!({ "message": title, "content": B64.encode(content), "sha": file_sha, "branch": branch })),
        )
        .await?;
        let pr = self
            .call(
                reqwest::Method::POST,
                "/pulls",
                Some(json!({ "title": title, "head": branch, "base": "main", "body": body })),
            )
            .await?;
        Ok(pr["html_url"].as_str().unwrap_or("?").to_string())
    }

    /// Open issue whose title starts with `prefix`, if any.
    pub async fn open_issue_with_prefix(&self, prefix: &str) -> anyhow::Result<Option<String>> {
        let issues = self
            .call(
                reqwest::Method::GET,
                "/issues?state=open&per_page=100",
                None,
            )
            .await?;
        Ok(issues
            .as_array()
            .into_iter()
            .flatten()
            .find(|i| {
                i["pull_request"].is_null()
                    && i["title"].as_str().is_some_and(|t| t.starts_with(prefix))
            })
            .and_then(|i| i["html_url"].as_str().map(String::from)))
    }

    pub async fn create_issue(&self, title: &str, body: &str) -> anyhow::Result<String> {
        let i = self
            .call(
                reqwest::Method::POST,
                "/issues",
                Some(json!({ "title": title, "body": body })),
            )
            .await?;
        Ok(i["html_url"].as_str().unwrap_or("?").to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUES: &str = "# bjw-s app-template v4 — Sonarr\ncontrollers:\n  sonarr:\n    containers:\n      app:\n        resources:\n          requests:\n            memory: 256Mi\n          limits:\n            memory: 1Gi # vu à 700Mi en pointe\n      sidecar:\n        resources:\n          limits:\n            memory: 64Mi\n";

    #[test]
    fn edits_only_the_target_line_and_keeps_comments() {
        let path = [
            "controllers",
            "sonarr",
            "containers",
            "app",
            "resources",
            "limits",
            "memory",
        ];
        let (out, old) = set_scalar(VALUES, &path, "2Gi").unwrap();
        assert_eq!(old, "1Gi");
        assert!(out.contains("            memory: 2Gi # vu à 700Mi en pointe\n"));
        assert!(
            out.contains("            memory: 256Mi\n")
                && out.contains("            memory: 64Mi\n")
        );
        assert_eq!(out.lines().count(), VALUES.lines().count());
        assert!(
            set_scalar(
                VALUES,
                &[
                    "controllers",
                    "sonarr",
                    "containers",
                    "nope",
                    "resources",
                    "limits",
                    "memory"
                ],
                "1Gi"
            )
            .is_err()
        );
    }

    #[test]
    fn finds_values_file_from_argocd_application() {
        let app = json!({"spec": {"sources": [
            {"chart": "app-template", "helm": {"valueFiles": ["$values/apps/media/sonarr/values.yaml"]}},
            {"ref": "values"}, {"path": "apps/media/sonarr"}]}});
        assert_eq!(
            values_file_path(&app).as_deref(),
            Some("apps/media/sonarr/values.yaml")
        );
        let evil = json!({"spec": {"sources": [{"helm": {"valueFiles": ["$values/apps/../../etc/values.yaml"]}}]}});
        assert_eq!(values_file_path(&evil), None);
    }

    #[test]
    fn memory_limit_doubles_with_cap() {
        assert_eq!(raised_memory_limit("1Gi").as_deref(), Some("2Gi"));
        assert_eq!(raised_memory_limit("384Mi").as_deref(), Some("768Mi"));
        assert_eq!(raised_memory_limit("3Gi").as_deref(), Some("4Gi"));
        assert_eq!(raised_memory_limit("4Gi"), None);
        assert_eq!(raised_memory_limit("500M"), None);
    }
}
