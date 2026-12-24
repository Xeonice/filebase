use std::time::Duration;

use aws_sdk_s3::Client;
use aws_sdk_s3::config::{Credentials, Region};
use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use filebase_core::{AppConfig, AppError};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ObjectHeadInfo {
    pub content_length: u64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RangeReadResult {
    pub bytes: Vec<u8>,
    pub total_bytes: u64,
    pub offset_bytes: u64,
    pub truncated: bool,
}

pub struct ObjectStreamResult {
    pub body: ByteStream,
    pub content_length: u64,
    pub content_type: Option<String>,
}

#[derive(Clone)]
pub struct S3Storage {
    client: Client,
    presign_client: Client,
    bucket: String,
}

impl S3Storage {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let client = build_client(
            &cfg.s3_endpoint,
            &cfg.s3_region,
            &cfg.s3_access_key,
            &cfg.s3_secret_key,
        );
        let presign_client = match cfg.s3_public_endpoint.as_deref() {
            Some(public_ep) if public_ep != cfg.s3_endpoint => build_client(
                public_ep,
                &cfg.s3_region,
                &cfg.s3_access_key,
                &cfg.s3_secret_key,
            ),
            _ => client.clone(),
        };
        Self {
            client,
            presign_client,
            bucket: cfg.s3_bucket.clone(),
        }
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Strict tenant-scoped object key; prevents cross-tenant deduplication side channels.
    pub fn tenant_blob_key(tenant_id: &str, sha256: &str) -> Result<String, AppError> {
        let tenant = tenant_id.trim();
        let digest = sha256.trim().to_ascii_lowercase();
        if tenant.is_empty() || tenant.contains('/') || tenant.contains("..") {
            return Err(AppError::BadRequest(
                "invalid tenant_id for blob key".to_owned(),
            ));
        }
        if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::BadRequest(
                "sha256 must be 64 hex chars".to_owned(),
            ));
        }
        Ok(format!("t/{tenant}/blobs/{}/{digest}", &digest[..2]))
    }

    /// Strict tenant-scoped object key for asynchronous rendition outputs.
    pub fn tenant_rendition_key(
        tenant_id: &str,
        rendition_id: Uuid,
        ext: &str,
    ) -> Result<String, AppError> {
        let tenant = tenant_id.trim();
        let ext_clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        if tenant.is_empty() || tenant.contains('/') || tenant.contains("..") {
            return Err(AppError::BadRequest(
                "invalid tenant_id for rendition key".to_owned(),
            ));
        }
        if ext_clean.is_empty() || !ext_clean.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AppError::BadRequest(
                "invalid file extension for rendition key".to_owned(),
            ));
        }
        Ok(format!("t/{tenant}/renditions/{rendition_id}.{ext_clean}"))
    }

    pub async fn head_bucket(&self) -> Result<(), AppError> {
        self.client
            .head_bucket()
            .bucket(&self.bucket)
            .send()
            .await
            .map_err(|err| AppError::Internal(format!("s3 head_bucket failed: {err}")))?;
        Ok(())
    }

    pub async fn ensure_bucket(&self) -> Result<(), AppError> {
        if self.head_bucket().await.is_ok() {
            return Ok(());
        }
        self.client
            .create_bucket()
            .bucket(&self.bucket)
            .send()
            .await
            .map_err(|err| AppError::Internal(format!("s3 create_bucket failed: {err}")))?;
        Ok(())
    }

    pub async fn head_object(&self, key: &str) -> Result<Option<ObjectHeadInfo>, AppError> {
        match self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(out) => Ok(Some(ObjectHeadInfo {
                content_length: out.content_length().unwrap_or(0).max(0) as u64,
                content_type: out.content_type().map(ToOwned::to_owned),
                etag: out.e_tag().map(ToOwned::to_owned),
            })),
            Err(SdkError::ServiceError(se)) => {
                if se.err().is_not_found() || se.raw().status().as_u16() == 404 {
                    Ok(None)
                } else {
                    Err(AppError::Internal(format!(
                        "s3 head_object service error: {}",
                        se.err()
                    )))
                }
            }
            Err(err) => Err(AppError::Internal(format!("s3 head_object failed: {err}"))),
        }
    }

    pub async fn put_bytes(
        &self,
        key: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<(), AppError> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .content_type(content_type)
            .body(ByteStream::from(bytes))
            .send()
            .await
            .map_err(|err| AppError::Internal(format!("s3 put_object failed: {err}")))?;
        Ok(())
    }

    /// Range-read object bytes safely without triggering S3 416 on empty files or past-EOF offsets.
    pub async fn get_range_bytes(
        &self,
        key: &str,
        offset: u64,
        max_bytes: u64,
    ) -> Result<RangeReadResult, AppError> {
        let head = self
            .head_object(key)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("object {key} not found")))?;
        let total_bytes = head.content_length;
        if total_bytes == 0 || offset >= total_bytes || max_bytes == 0 {
            return Ok(RangeReadResult {
                bytes: Vec::new(),
                total_bytes,
                offset_bytes: offset,
                truncated: false,
            });
        }
        let end = offset.saturating_add(max_bytes).min(total_bytes) - 1;
        let range = format!("bytes={offset}-{end}");
        let out = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .range(range)
            .send()
            .await
            .map_err(|err| AppError::Internal(format!("s3 get_object range failed: {err}")))?;
        let data = out
            .body
            .collect()
            .await
            .map_err(|err| AppError::Internal(format!("s3 body collect failed: {err}")))?;
        let bytes = data.into_bytes().to_vec();
        let truncated = end.saturating_add(1) < total_bytes;
        Ok(RangeReadResult {
            bytes,
            total_bytes,
            offset_bytes: offset,
            truncated,
        })
    }

    pub async fn presign_put(
        &self,
        key: &str,
        content_type: &str,
        ttl_secs: u64,
    ) -> Result<String, AppError> {
        let cfg = PresigningConfig::expires_in(Duration::from_secs(ttl_secs))
            .map_err(|err| AppError::BadRequest(format!("invalid presign ttl: {err}")))?;
        let presigned = self
            .presign_client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .content_type(content_type)
            .presigned(cfg)
            .await
            .map_err(|err| AppError::Internal(format!("s3 presign_put failed: {err}")))?;
        Ok(presigned.uri().to_owned())
    }

    /// Stream an object directly from RustFS without buffering its full body in memory.
    pub async fn get_object_stream(&self, key: &str) -> Result<ObjectStreamResult, AppError> {
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(out) => Ok(ObjectStreamResult {
                content_length: out.content_length().unwrap_or(0).max(0) as u64,
                content_type: out.content_type().map(ToOwned::to_owned),
                body: out.body,
            }),
            Err(SdkError::ServiceError(se)) => {
                if se.err().is_no_such_key() || se.raw().status().as_u16() == 404 {
                    Err(AppError::NotFound(format!("object {key} not found")))
                } else {
                    Err(AppError::Internal(format!(
                        "s3 get_object service error: {}",
                        se.err()
                    )))
                }
            }
            Err(err) => Err(AppError::Internal(format!("s3 get_object failed: {err}"))),
        }
    }

    pub async fn presign_get(&self, key: &str, ttl_secs: u64) -> Result<String, AppError> {
        let cfg = PresigningConfig::expires_in(Duration::from_secs(ttl_secs))
            .map_err(|err| AppError::BadRequest(format!("invalid presign ttl: {err}")))?;
        let presigned = self
            .presign_client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .presigned(cfg)
            .await
            .map_err(|err| AppError::Internal(format!("s3 presign_get failed: {err}")))?;
        Ok(presigned.uri().to_owned())
    }

    /// Generate a presigned GET URL bound to the internal S3 endpoint for worker-to-service transfers.
    pub async fn presign_get_internal(&self, key: &str, ttl_secs: u64) -> Result<String, AppError> {
        let cfg = PresigningConfig::expires_in(Duration::from_secs(ttl_secs))
            .map_err(|err| AppError::BadRequest(format!("invalid presign ttl: {err}")))?;
        let presigned = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .presigned(cfg)
            .await
            .map_err(|err| AppError::Internal(format!("s3 presign_get_internal failed: {err}")))?;
        Ok(presigned.uri().to_owned())
    }

    /// Generate a presigned PUT URL bound to the internal S3 endpoint for rendition runners.
    pub async fn presign_put_internal(
        &self,
        key: &str,
        content_type: &str,
        ttl_secs: u64,
    ) -> Result<String, AppError> {
        let cfg = PresigningConfig::expires_in(Duration::from_secs(ttl_secs))
            .map_err(|err| AppError::BadRequest(format!("invalid presign ttl: {err}")))?;
        let presigned = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .content_type(content_type)
            .presigned(cfg)
            .await
            .map_err(|err| AppError::Internal(format!("s3 presign_put_internal failed: {err}")))?;
        Ok(presigned.uri().to_owned())
    }

    /// Stream an object incrementally to compute its SHA-256 hex digest and size without full RAM buffering.
    pub async fn compute_sha256_streaming(&self, key: &str) -> Result<(String, u64), AppError> {
        let mut obj = self.get_object_stream(key).await?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        while let Some(chunk_res) = obj.body.next().await {
            let chunk = chunk_res
                .map_err(|err| AppError::Internal(format!("s3 stream read failed: {err}")))?;
            total = total.saturating_add(chunk.len() as u64);
            hasher.update(&chunk);
        }
        Ok((hex::encode(hasher.finalize()), total))
    }
}

fn build_client(endpoint: &str, region: &str, access_key: &str, secret_key: &str) -> Client {
    let creds = Credentials::new(
        access_key.to_owned(),
        secret_key.to_owned(),
        None,
        None,
        "filebase-env",
    );
    let s3_conf = aws_sdk_s3::Config::builder()
        .behavior_version_latest()
        .region(Region::new(region.to_owned()))
        .endpoint_url(endpoint.to_owned())
        .credentials_provider(creds)
        .force_path_style(true)
        .build();
    Client::from_conf(s3_conf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_key_is_isolated_by_tenant() {
        let sha = "a".repeat(64);
        let k1 = S3Storage::tenant_blob_key("t_acme", &sha).unwrap();
        let k2 = S3Storage::tenant_blob_key("t_beta", &sha).unwrap();
        assert_eq!(k1, format!("t/t_acme/blobs/aa/{sha}"));
        assert_eq!(k2, format!("t/t_beta/blobs/aa/{sha}"));
        assert_ne!(k1, k2);
    }

    #[test]
    fn blob_key_rejects_traversal_and_bad_digest() {
        let sha = "b".repeat(64);
        assert!(S3Storage::tenant_blob_key("../etc", &sha).is_err());
        assert!(S3Storage::tenant_blob_key("t_a/b", &sha).is_err());
        assert!(S3Storage::tenant_blob_key("t_acme", "not-a-sha").is_err());
    }

    #[test]
    fn rendition_key_is_isolated_and_validates_extension() {
        let rid = Uuid::new_v4();
        let key = S3Storage::tenant_rendition_key("t_acme", rid, ".MD").unwrap();
        assert_eq!(key, format!("t/t_acme/renditions/{rid}.md"));
        assert!(S3Storage::tenant_rendition_key("../x", rid, "md").is_err());
        assert!(S3Storage::tenant_rendition_key("t_acme", rid, "md/evil").is_err());
        assert!(S3Storage::tenant_rendition_key("t_acme", rid, "").is_err());
    }
}
