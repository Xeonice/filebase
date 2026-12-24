use std::env;

/// Authentication cutover mode aligned with Control Plane HANDOFF v1.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpAuthMode {
    Standalone,
    Dual,
    Jwks,
}

impl CpAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Dual => "dual",
            Self::Jwks => "jwks",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standalone" | "legacy" => Some(Self::Standalone),
            "dual" => Some(Self::Dual),
            "jwks" | "cp_only" => Some(Self::Jwks),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub database_url: String,
    pub redis_url: String,
    pub s3_endpoint: String,
    pub s3_public_endpoint: Option<String>,
    pub s3_bucket: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub s3_region: String,
    pub cp_internal_url: Option<String>,
    pub cp_jwks_url: Option<String>,
    pub cp_auth_mode: CpAuthMode,
    pub cp_expected_issuer: String,
    pub trusted_service_key: String,
    pub capability_jwt_secret: String,
    pub mcp_allowed_hosts: Vec<String>,
    pub gpu_max_concurrency: usize,
    pub max_upload_bytes: u64,
    pub soft_delete_days: u32,
    pub audit_retention_days: u32,
    pub openviking_base_url: Option<String>,
    pub openviking_api_key: Option<String>,
    pub openviking_reconcile_interval_secs: u64,
    pub audit_webhook_url: Option<String>,
    pub collabora_public_url: String,
    pub wopi_base_url: String,
    pub wopi_token_ttl_secs: u64,
    pub mineru_runner_url: Option<String>,
    pub docling_runner_url: Option<String>,
    pub ffmpeg_runner_url: Option<String>,
    pub rendition_timeout_secs: u64,
    pub rendition_max_retries: i32,
    pub auto_rendition_on_upload: bool,
    pub outbox_poll_interval_ms: u64,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let _ = dotenvy::dotenv();

        let mcp_allowed_hosts = env_or("MCP_ALLOWED_HOSTS", "localhost,127.0.0.1")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let cp_internal_url = env_opt("CP_INTERNAL_URL");
        let cp_jwks_url = env_opt("CP_JWKS_URL").or_else(|| {
            cp_internal_url
                .as_deref()
                .map(|base| format!("{}/.well-known/jwks.json", base.trim_end_matches('/')))
        });
        let cp_auth_mode = env_opt("CP_AUTH_MODE")
            .and_then(|v| CpAuthMode::parse(&v))
            .unwrap_or(if cp_jwks_url.is_some() {
                CpAuthMode::Jwks
            } else {
                CpAuthMode::Standalone
            });
        let trusted_service_key = env_opt("CP_SERVICE_KEY")
            .or_else(|| env_opt("TRUSTED_SERVICE_KEY"))
            .unwrap_or_else(|| "dev-trusted-service-key".to_owned());
        let audit_webhook_url = env_opt("CP_AUDIT_INGEST_URL")
            .or_else(|| env_opt("AUDIT_WEBHOOK_URL"))
            .or_else(|| {
                cp_internal_url
                    .as_deref()
                    .map(|base| format!("{}/internal/v1/audit/ingest", base.trim_end_matches('/')))
            });

        Self {
            bind_addr: env_or("FILEBASE_BIND_ADDR", "0.0.0.0:8080"),
            database_url: env_or(
                "DATABASE_URL",
                "postgres://filebase:filebase@127.0.0.1:5432/filebase",
            ),
            redis_url: env_or("REDIS_URL", "redis://127.0.0.1:6379"),
            s3_endpoint: env_or("S3_ENDPOINT", "http://127.0.0.1:9000"),
            s3_public_endpoint: env_opt("S3_PUBLIC_ENDPOINT"),
            s3_bucket: env_or("S3_BUCKET", "filebase"),
            s3_access_key: env_or("S3_ACCESS_KEY", "rustfsadmin"),
            s3_secret_key: env_or("S3_SECRET_KEY", "rustfsadmin"),
            s3_region: env_or("S3_REGION", "us-east-1"),
            cp_internal_url,
            cp_jwks_url,
            cp_auth_mode,
            cp_expected_issuer: env_or("CP_EXPECTED_ISSUER", "control-plane"),
            trusted_service_key,
            capability_jwt_secret: env_or("CAPABILITY_JWT_SECRET", "dev-capability-jwt-secret"),
            mcp_allowed_hosts,
            gpu_max_concurrency: env_parse("GPU_MAX_CONCURRENCY", 1usize).max(1),
            max_upload_bytes: env_parse("FILEBASE_MAX_UPLOAD_BYTES", 2_147_483_648u64),
            soft_delete_days: env_parse("FILEBASE_SOFT_DELETE_DAYS", 30u32),
            audit_retention_days: env_parse("FILEBASE_AUDIT_RETENTION_DAYS", 365u32),
            openviking_base_url: env_opt("OPENVIKING_BASE_URL"),
            openviking_api_key: env_opt("OPENVIKING_API_KEY"),
            openviking_reconcile_interval_secs: env_parse(
                "OPENVIKING_RECONCILE_INTERVAL_SECS",
                86_400u64,
            ),
            audit_webhook_url,
            collabora_public_url: env_or("COLLABORA_PUBLIC_URL", "https://filebase.localhost"),
            wopi_base_url: env_or("WOPI_BASE_URL", "http://filebase-server:8080"),
            wopi_token_ttl_secs: env_parse("WOPI_TOKEN_TTL_SECS", 1_800u64).clamp(60, 7_200),
            mineru_runner_url: env_opt("MINERU_RUNNER_URL"),
            docling_runner_url: env_opt("DOCLING_RUNNER_URL"),
            ffmpeg_runner_url: env_opt("FFMPEG_RUNNER_URL"),
            rendition_timeout_secs: env_parse("RENDITION_TIMEOUT_SECS", 600u64).clamp(5, 3_600),
            rendition_max_retries: env_parse("RENDITION_MAX_RETRIES", 3i32).clamp(1, 10),
            auto_rendition_on_upload: env_bool("AUTO_RENDITION_ON_UPLOAD", false),
            outbox_poll_interval_ms: env_parse("OUTBOX_POLL_INTERVAL_MS", 2_000u64).max(200),
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<T>().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match env::var(key)
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}
