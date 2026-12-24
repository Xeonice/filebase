export type Capability =
  | "read"
  | "preview"
  | "download"
  | "upload"
  | "wopi_write"
  | "agent_write"
  | "delete";

export interface DlpPolicy {
  allow_download: boolean;
  allow_print: boolean;
  allow_copy: boolean;
  watermark?: string | null;
}

export interface CapabilityTokenClaims {
  iss: string;
  jti: string;
  tenant_id: string;
  actor_id: string;
  actor_display_name?: string | null;
  dsh_session_id?: string | null;
  allowed_projects: string[];
  caps: Capability[];
  dlp: DlpPolicy;
  exp: number;
}

export interface FilebasePluginConfig {
  baseUrl: string;
  mcpEndpoint: string;
  tokenProvider: "control-plane-session" | "env";
  features?: {
    projectMountBar?: boolean;
    atMention?: boolean;
    archiveAgentOutput?: boolean;
    collaborativeEdit?: boolean;
  };
}

export interface ProjectSummary {
  id: string;
  tenant_id: string;
  name: string;
  description: string;
  sync_to_openviking_default: boolean;
  dlp_defaults?: Partial<DlpPolicy>;
  archived_at?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface FolderSummary {
  id: string;
  tenant_id: string;
  project_id: string;
  parent_id?: string | null;
  name: string;
  path_ltree: string;
  created_by: string;
}

export type RenditionKind =
  | "thumbnail"
  | "pdf_preview"
  | "parsed_markdown"
  | "transcript"
  | "transcoded_mp4"
  | "keyframes";

export interface RenditionSummary {
  id: string;
  kind: RenditionKind;
  status: "pending" | "processing" | "ready" | "failed" | "skipped";
  parser_engine: string;
  updated_at?: string;
}

export interface ArtifactSummary {
  id: string;
  tenant_id?: string;
  project_id: string;
  folder_id?: string | null;
  name: string;
  origin: "user_upload" | "agent_output" | "imported";
  category: "source" | "deliverable";
  current_version_id?: string | null;
  tags?: string[];
  dsh_session_id?: string | null;
  agent_run_id?: string | null;
  prompt_ref?: string | null;
  sync_to_openviking?: boolean;
  openviking_uri?: string | null;
  openviking_status: "disabled" | "pending" | "synced" | "failed" | "deleted";
  dlp_policy?: Partial<DlpPolicy> | null;
  created_by?: string;
  deleted_at?: string | null;
  purge_after?: string | null;
  renditions?: RenditionSummary[];
}

export interface ArtifactVersionSummary {
  id: string;
  tenant_id: string;
  artifact_id: string;
  version_no: number;
  blob_id: string;
  size_bytes: number;
  mime_type: string;
  sha256: string;
  source_kind: "upload" | "wopi_save" | "agent_write" | "restore";
  comment: string;
  created_by: string;
  created_at: string;
}

export interface ArtifactDetail {
  artifact: ArtifactSummary;
  current_version: ArtifactVersionSummary | null;
  renditions: RenditionSummary[];
}

export interface InitUploadResult {
  upload_mode: "direct_s3" | "deduplicated";
  blob_exists: boolean;
  s3_key: string;
  sha256: string;
  upload_url: string | null;
  expires_in_secs: number;
  max_upload_bytes: number;
}

export interface UploadMutationResult {
  artifact: ArtifactSummary;
  version: ArtifactVersionSummary;
  deduplicated: boolean;
  skippedPut?: boolean;
}

export interface ReadTextResult {
  artifact_id: string;
  version_id: string;
  version_no: number;
  source: string;
  offset_bytes: number;
  returned_bytes: number;
  total_bytes: number;
  truncated: boolean;
  content_text: string;
}

export interface PresignedUrlResult {
  artifact_id: string;
  version_id: string;
  version_no: number;
  sha256: string;
  mime_type: string;
  size_bytes: number;
  url: string;
  expires_in_secs: number;
}

export interface SaveAgentOutputParams {
  name: string;
  content_text: string;
  mime_type?: string;
  folder_id?: string | null;
  dsh_session_id: string;
  agent_run_id: string;
  prompt_ref?: string;
  tags?: string[];
  sync_to_openviking?: boolean;
  comment?: string;
}

export interface DeleteRestoreResult {
  artifact_id: string;
  deleted_at: string | null;
  purge_after: string | null;
  openviking_status: string;
}

export interface WopiSessionResult {
  artifact_id: string;
  access_token: string;
  access_token_ttl_ms: number;
  wopi_src: string;
  editor_url: string;
  can_write: boolean;
  dlp: DlpPolicy;
}

export interface FilebaseClientOptions {
  baseUrl: string;
  getToken: () => string | Promise<string>;
  fetchImpl?: typeof fetch;
}
