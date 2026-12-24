use axum::http::request::Parts;
use filebase_core::{AppError, AuditActorType};
use filebase_engine::artifacts::{
    ListArtifactsQuery, ReadTextQuery, RequestRenditionInput, SaveAgentOutputInput,
    get_artifact_detail, get_download_url, list_artifacts, read_artifact_text, request_rendition,
    save_agent_output,
};
use filebase_engine::projects::list_projects;
use filebase_engine::{AuthContext, FilebaseEngine};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Extension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{ErrorCode, ServerCapabilities, ServerConfig};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectListArgs {
    /// Include archived projects when true.
    #[serde(default)]
    pub include_archived: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArtifactListArgs {
    pub project_id: String,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArtifactIdArgs {
    pub artifact_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArtifactReadTextArgs {
    pub artifact_id: String,
    #[serde(default)]
    pub prefer_rendition: Option<String>,
    #[serde(default)]
    pub offset_bytes: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SaveOutputArgs {
    pub project_id: String,
    pub name: String,
    pub content_text: String,
    pub dsh_session_id: String,
    pub agent_run_id: String,
    #[serde(default)]
    pub prompt_ref: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub sync_to_openviking: Option<bool>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestRenditionArgs {
    pub artifact_id: String,
    pub kind: String,
    #[serde(default)]
    pub parser_engine: Option<String>,
}

/// Official `rmcp` server exposing filebase artifact tools over stateless Streamable HTTP.
#[derive(Clone)]
pub struct FilebaseMcpServer {
    engine: FilebaseEngine,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl FilebaseMcpServer {
    pub fn new(engine: FilebaseEngine) -> Self {
        Self {
            engine,
            tool_router: Self::tool_router(),
        }
    }

    async fn auth_agent(&self, parts: &Parts) -> Result<AuthContext, ErrorData> {
        self.engine
            .authenticate(&parts.headers, Some(AuditActorType::Agent))
            .await
            .map_err(map_app_error)
    }

    #[tool(description = "Return filebase MCP engine metadata and milestone readiness status.")]
    async fn filebase_server_info(&self) -> Result<String, ErrorData> {
        Ok(serde_json::json!({
            "service": "filebase",
            "mode": "pure-engine",
            "version": env!("CARGO_PKG_VERSION"),
            "milestone": "M1",
            "stateless_http": true,
            "tools": [
                "filebase_project_list",
                "filebase_artifact_list",
                "filebase_artifact_metadata",
                "filebase_artifact_read_text",
                "filebase_artifact_download_url",
                "filebase_artifact_save_output",
                "filebase_artifact_request_rendition"
            ]
        })
        .to_string())
    }

    #[tool(description = "List projects permitted by the caller's Capability Token.")]
    async fn filebase_project_list(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<ProjectListArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let projects = list_projects(&self.engine, &ctx, args.include_archived)
            .await
            .map_err(map_app_error)?;
        to_json_string(&serde_json::json!({ "projects": projects }))
    }

    #[tool(description = "List artifacts and renditions inside an allowed project.")]
    async fn filebase_artifact_list(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<ArtifactListArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let project_id = parse_uuid("project_id", &args.project_id)?;
        let folder_id = args
            .folder_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_uuid("folder_id", s))
            .transpose()?;
        let artifacts = list_artifacts(
            &self.engine,
            &ctx,
            project_id,
            ListArtifactsQuery {
                folder_id,
                category: args.category,
                origin: args.origin,
                q: args.q,
                limit: args.limit,
                offset: args.offset,
            },
        )
        .await
        .map_err(map_app_error)?;
        to_json_string(&serde_json::json!({ "artifacts": artifacts }))
    }

    #[tool(
        description = "Fetch metadata, DLP policy, renditions, and OpenViking URI for an artifact."
    )]
    async fn filebase_artifact_metadata(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<ArtifactIdArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let artifact_id = parse_uuid("artifact_id", &args.artifact_id)?;
        let detail = get_artifact_detail(&self.engine, &ctx, artifact_id)
            .await
            .map_err(map_app_error)?;
        to_json_string(&detail)
    }

    #[tool(
        description = "Read text chunks from an artifact or its parsed_markdown/transcript rendition (<= 64 KiB default, 256 KiB max)."
    )]
    async fn filebase_artifact_read_text(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<ArtifactReadTextArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let artifact_id = parse_uuid("artifact_id", &args.artifact_id)?;
        let result = read_artifact_text(
            &self.engine,
            &ctx,
            artifact_id,
            ReadTextQuery {
                prefer_rendition: args.prefer_rendition,
                offset_bytes: args.offset_bytes,
                max_bytes: args.max_bytes,
            },
        )
        .await
        .map_err(map_app_error)?;
        to_json_string(&result)
    }

    #[tool(description = "Request a short-lived presigned download URL if DLP allows downloads.")]
    async fn filebase_artifact_download_url(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<ArtifactIdArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let artifact_id = parse_uuid("artifact_id", &args.artifact_id)?;
        let result = get_download_url(&self.engine, &ctx, artifact_id, None)
            .await
            .map_err(map_app_error)?;
        to_json_string(&result)
    }

    #[tool(
        description = "Archive an agent output as an immutable artifact version with DSH session provenance."
    )]
    async fn filebase_artifact_save_output(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<SaveOutputArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let project_id = parse_uuid("project_id", &args.project_id)?;
        let folder_id = args
            .folder_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_uuid("folder_id", s))
            .transpose()?;
        let result = save_agent_output(
            &self.engine,
            &ctx,
            project_id,
            SaveAgentOutputInput {
                name: args.name,
                content_text: args.content_text,
                mime_type: args.mime_type,
                folder_id,
                dsh_session_id: args.dsh_session_id,
                agent_run_id: args.agent_run_id,
                prompt_ref: args.prompt_ref,
                tags: args.tags,
                sync_to_openviking: args.sync_to_openviking,
                comment: args.comment,
            },
        )
        .await
        .map_err(map_app_error)?;
        to_json_string(&result)
    }

    #[tool(
        description = "Enqueue an asynchronous rendition job (parsed_markdown/transcript/pdf_preview)."
    )]
    async fn filebase_artifact_request_rendition(
        &self,
        Extension(parts): Extension<Parts>,
        Parameters(args): Parameters<RequestRenditionArgs>,
    ) -> Result<String, ErrorData> {
        let ctx = self.auth_agent(&parts).await?;
        let artifact_id = parse_uuid("artifact_id", &args.artifact_id)?;
        let rendition = request_rendition(
            &self.engine,
            &ctx,
            artifact_id,
            RequestRenditionInput {
                kind: args.kind,
                parser_engine: args.parser_engine,
            },
        )
        .await
        .map_err(map_app_error)?;
        to_json_string(&rendition)
    }
}

#[tool_handler]
impl ServerHandler for FilebaseMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Filebase artifact storage pure engine. Caller must present a scoped Capability Token.",
        )
    }
}

/// Build a stateless Streamable HTTP MCP service ready to mount at `/mcp`.
pub fn streamable_http_service(
    engine: FilebaseEngine,
    allowed_hosts: Vec<String>,
) -> StreamableHttpService<FilebaseMcpServer, NeverSessionManager> {
    let mut cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    if !allowed_hosts.is_empty() {
        cfg = cfg.with_allowed_hosts(allowed_hosts);
    }
    StreamableHttpService::new(
        move || Ok(FilebaseMcpServer::new(engine.clone())),
        NeverSessionManager::default().into(),
        cfg,
    )
}

fn parse_uuid(field: &str, raw: &str) -> Result<Uuid, ErrorData> {
    Uuid::parse_str(raw.trim()).map_err(|err| {
        ErrorData::new(
            ErrorCode::INVALID_PARAMS,
            format!("invalid {field}: {err}"),
            Some(serde_json::json!({ "code": "bad_request", "field": field })),
        )
    })
}

fn to_json_string<T: serde::Serialize>(val: &T) -> Result<String, ErrorData> {
    serde_json::to_string(val).map_err(|err| {
        ErrorData::new(
            ErrorCode::INTERNAL_ERROR,
            format!("failed to serialize tool response: {err}"),
            None,
        )
    })
}

fn map_app_error(err: AppError) -> ErrorData {
    let (status, code) = err.status_and_code();
    let rpc_code = match status.as_u16() {
        404 => ErrorCode::RESOURCE_NOT_FOUND,
        400 => ErrorCode::INVALID_PARAMS,
        401 => ErrorCode(-32001),
        403 => ErrorCode(-32003),
        409 => ErrorCode(-32009),
        _ => ErrorCode::INTERNAL_ERROR,
    };
    ErrorData::new(
        rpc_code,
        err.to_string(),
        Some(serde_json::json!({
            "code": code,
            "http_status": status.as_u16()
        })),
    )
}
