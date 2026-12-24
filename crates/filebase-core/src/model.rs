use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Read,
    Preview,
    Download,
    Upload,
    WopiWrite,
    AgentWrite,
    Delete,
}

impl Capability {
    pub fn as_perm_code(self) -> &'static str {
        match self {
            Self::Read => "filebase.artifact:read",
            Self::Preview => "filebase.artifact:preview",
            Self::Download => "filebase.artifact:download",
            Self::Upload => "filebase.artifact:upload",
            Self::WopiWrite => "filebase.artifact:wopi_write",
            Self::AgentWrite => "filebase.artifact:agent_write",
            Self::Delete => "filebase.artifact:delete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactOrigin {
    UserUpload,
    AgentOutput,
    Imported,
}

impl ArtifactOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserUpload => "user_upload",
            Self::AgentOutput => "agent_output",
            Self::Imported => "imported",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "user_upload" => Some(Self::UserUpload),
            "agent_output" => Some(Self::AgentOutput),
            "imported" => Some(Self::Imported),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCategory {
    Source,
    Deliverable,
}

impl ArtifactCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Deliverable => "deliverable",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "source" => Some(Self::Source),
            "deliverable" => Some(Self::Deliverable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenditionKind {
    Thumbnail,
    PdfPreview,
    ParsedMarkdown,
    Transcript,
    TranscodedMp4,
    Keyframes,
}

impl RenditionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Thumbnail => "thumbnail",
            Self::PdfPreview => "pdf_preview",
            Self::ParsedMarkdown => "parsed_markdown",
            Self::Transcript => "transcript",
            Self::TranscodedMp4 => "transcoded_mp4",
            Self::Keyframes => "keyframes",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "thumbnail" => Some(Self::Thumbnail),
            "pdf_preview" => Some(Self::PdfPreview),
            "parsed_markdown" => Some(Self::ParsedMarkdown),
            "transcript" => Some(Self::Transcript),
            "transcoded_mp4" => Some(Self::TranscodedMp4),
            "keyframes" => Some(Self::Keyframes),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenditionStatus {
    Pending,
    Processing,
    Ready,
    Failed,
    Skipped,
}

impl RenditionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    Processing,
    Done,
    DeadLetter,
}

impl OutboxStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Done => "done",
            Self::DeadLetter => "dead_letter",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorType {
    User,
    Agent,
    Service,
    System,
}

impl AuditActorType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Agent => "agent",
            Self::Service => "service",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Denied,
    Error,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpPolicy {
    #[serde(default = "default_true")]
    pub allow_download: bool,
    #[serde(default)]
    pub allow_print: bool,
    #[serde(default)]
    pub allow_copy: bool,
    #[serde(default)]
    pub watermark: Option<String>,
}

impl DlpPolicy {
    pub fn non_empty_watermark(&self) -> Option<String> {
        self.watermark
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    }
}

impl Default for DlpPolicy {
    fn default() -> Self {
        Self {
            allow_download: true,
            allow_print: false,
            allow_copy: false,
            watermark: None,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: Uuid,
    pub tenant_id: String,
    pub name: String,
    pub description: String,
    pub sync_to_openviking_default: bool,
    pub dlp_defaults: serde_json::Value,
    pub created_by: String,
    pub archived_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    pub id: Uuid,
    pub tenant_id: String,
    pub project_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub name: String,
    pub path_ltree: String,
    pub created_by: String,
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: Uuid,
    pub tenant_id: String,
    pub project_id: Uuid,
    pub folder_id: Option<Uuid>,
    pub name: String,
    pub origin: ArtifactOrigin,
    pub category: ArtifactCategory,
    pub current_version_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub dsh_session_id: Option<String>,
    pub agent_run_id: Option<String>,
    pub prompt_ref: Option<String>,
    pub sync_to_openviking: bool,
    pub openviking_uri: Option<String>,
    pub openviking_status: String,
    pub dlp_policy: Option<serde_json::Value>,
    pub created_by: String,
    pub deleted_at: Option<DateTime<Utc>>,
    pub purge_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactVersion {
    pub id: Uuid,
    pub tenant_id: String,
    pub artifact_id: Uuid,
    pub version_no: i32,
    pub blob_id: Uuid,
    pub size_bytes: i64,
    pub mime_type: String,
    pub sha256: String,
    pub source_kind: String,
    pub comment: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRendition {
    pub id: Uuid,
    pub tenant_id: String,
    pub artifact_id: Uuid,
    pub version_id: Uuid,
    pub kind: String,
    pub status: String,
    pub parser_engine: String,
    pub parser_version: Option<String>,
    pub blob_id: Option<Uuid>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub id: Uuid,
    pub tenant_id: String,
    pub occurred_at: DateTime<Utc>,
    pub actor_id: Option<String>,
    pub actor_type: String,
    pub dsh_session_id: Option<String>,
    pub agent_run_id: Option<String>,
    pub request_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub artifact_sha256: Option<String>,
    pub version_no: Option<i32>,
    pub outcome: String,
    pub details: serde_json::Value,
    pub forwarded_at: Option<DateTime<Utc>>,
}
