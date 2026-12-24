use anyhow::Context;
use async_trait::async_trait;
use reqwest::StatusCode;

/// Adapter boundary matching the verified OpenViking HTTP contract
/// (`ghcr.io/volcengine/openviking:latest`).
#[async_trait]
pub trait OpenVikingClient: Send + Sync {
    async fn upsert_resource(
        &self,
        account_id: &str,
        user_id: &str,
        target_uri: &str,
        source_url: &str,
        source_name: &str,
    ) -> anyhow::Result<()>;

    async fn delete_resource(
        &self,
        account_id: &str,
        user_id: &str,
        target_uri: &str,
    ) -> anyhow::Result<()>;

    async fn list_children(
        &self,
        account_id: &str,
        user_id: &str,
        dir_uri: &str,
    ) -> anyhow::Result<Vec<String>>;
}

#[derive(Clone)]
pub struct HttpOpenVikingClient {
    http: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
}

impl HttpOpenVikingClient {
    pub fn new(base_url: String, api_key: Option<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key,
        }
    }

    fn apply_auth(
        &self,
        mut req: reqwest::RequestBuilder,
        account_id: &str,
        user_id: &str,
    ) -> reqwest::RequestBuilder {
        req = req
            .header("X-OpenViking-Account", account_id)
            .header("X-OpenViking-User", user_id);
        if let Some(key) = &self.api_key {
            req = req.header("X-API-Key", key);
        }
        req
    }
}

#[async_trait]
impl OpenVikingClient for HttpOpenVikingClient {
    async fn upsert_resource(
        &self,
        account_id: &str,
        user_id: &str,
        target_uri: &str,
        source_url: &str,
        source_name: &str,
    ) -> anyhow::Result<()> {
        let req = self.apply_auth(
            self.http
                .post(format!("{}/api/v1/resources", self.base_url))
                .json(&serde_json::json!({
                    "path": source_url,
                    "to": target_uri,
                    "create_parent": true,
                    "source_name": source_name,
                    "wait": true
                })),
            account_id,
            user_id,
        );
        let resp = req
            .send()
            .await
            .context("openviking upsert request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("openviking upsert returned HTTP {status}: {body}");
        }
        Ok(())
    }

    async fn delete_resource(
        &self,
        account_id: &str,
        user_id: &str,
        target_uri: &str,
    ) -> anyhow::Result<()> {
        let req = self.apply_auth(
            self.http
                .delete(format!("{}/api/v1/resources", self.base_url))
                .query(&[("uri", target_uri), ("recursive", "true"), ("wait", "true")]),
            account_id,
            user_id,
        );
        let resp = req
            .send()
            .await
            .context("openviking delete request failed")?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("openviking delete returned HTTP {status}: {body}");
        }
        Ok(())
    }

    async fn list_children(
        &self,
        account_id: &str,
        user_id: &str,
        dir_uri: &str,
    ) -> anyhow::Result<Vec<String>> {
        let req = self.apply_auth(
            self.http
                .get(format!("{}/api/v1/fs/ls", self.base_url))
                .query(&[("uri", dir_uri), ("simple", "true")]),
            account_id,
            user_id,
        );
        let resp = req
            .send()
            .await
            .context("openviking fs/ls request failed")?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("openviking fs/ls returned HTTP {status}: {body}");
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .context("invalid openviking fs/ls JSON response")?;
        Ok(parse_ls_children(dir_uri, &body))
    }
}

pub fn parse_ls_children(dir_uri: &str, body: &serde_json::Value) -> Vec<String> {
    let base = dir_uri.trim_end_matches('/');
    let entries = body
        .get("result")
        .and_then(|r| {
            r.as_array()
                .or_else(|| r.get("items").and_then(serde_json::Value::as_array))
                .or_else(|| r.get("entries").and_then(serde_json::Value::as_array))
        })
        .or_else(|| body.as_array());

    let Some(items) = entries else {
        return Vec::new();
    };

    items
        .iter()
        .filter_map(|item| {
            let raw = item
                .as_str()
                .or_else(|| item.get("uri").and_then(serde_json::Value::as_str))
                .or_else(|| item.get("path").and_then(serde_json::Value::as_str))
                .or_else(|| item.get("name").and_then(serde_json::Value::as_str))?;
            let trimmed = raw.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with("viking://") {
                Some(trimmed.to_owned())
            } else {
                Some(format!("{base}/{}", trimmed.trim_start_matches('/')))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_and_object_ls_responses() {
        let dir = "viking://resources/projects/p1";
        let simple = serde_json::json!({
            "status": "ok",
            "result": ["art-1", "viking://resources/projects/p1/art-2/"]
        });
        assert_eq!(
            parse_ls_children(dir, &simple),
            vec![
                "viking://resources/projects/p1/art-1",
                "viking://resources/projects/p1/art-2"
            ]
        );

        let objects = serde_json::json!({
            "status": "ok",
            "result": {
                "entries": [
                    {"uri": "viking://resources/projects/p1/art-3"},
                    {"name": "art-4"}
                ]
            }
        });
        assert_eq!(
            parse_ls_children(dir, &objects),
            vec![
                "viking://resources/projects/p1/art-3",
                "viking://resources/projects/p1/art-4"
            ]
        );
    }
}
