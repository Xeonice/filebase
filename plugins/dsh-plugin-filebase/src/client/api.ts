import type {
  ArtifactDetail,
  ArtifactSummary,
  ArtifactVersionSummary,
  DeleteRestoreResult,
  FilebaseClientOptions,
  FolderSummary,
  InitUploadResult,
  PresignedUrlResult,
  ProjectSummary,
  ReadTextResult,
  RenditionKind,
  RenditionSummary,
  SaveAgentOutputParams,
  UploadMutationResult,
  WopiSessionResult,
} from "../types.js";

export class FilebaseApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "FilebaseApiError";
    this.status = status;
    this.code = code;
  }
}

/** Compute lowercase SHA-256 hex digest using standard Web Crypto API. */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy.buffer);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export interface UploadFileParams {
  projectId: string;
  name: string;
  bytes: Uint8Array;
  mimeType?: string;
  folderId?: string | null;
  artifactId?: string | null;
  origin?: "user_upload" | "agent_output" | "imported";
  category?: "source" | "deliverable";
  tags?: string[];
  dshSessionId?: string;
  agentRunId?: string;
  promptRef?: string;
  syncToOpenViking?: boolean;
  comment?: string;
}

export interface ListArtifactsParams {
  folderId?: string;
  category?: "source" | "deliverable";
  origin?: "user_upload" | "agent_output" | "imported";
  q?: string;
  limit?: number;
  offset?: number;
}

export class FilebaseClient {
  private readonly baseUrl: string;
  private readonly getToken: () => string | Promise<string>;
  private readonly fetchImpl: typeof fetch;

  constructor(options: FilebaseClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.getToken = options.getToken;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
    const token = await this.getToken();
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${token}`);
    if (init.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });
    const text = await resp.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }
    if (!resp.ok) {
      const errObj =
        parsed && typeof parsed === "object" && "error" in parsed
          ? (parsed as { error?: { code?: string; message?: string } }).error
          : undefined;
      throw new FilebaseApiError(
        resp.status,
        errObj?.code ?? `http_${resp.status}`,
        errObj?.message ?? (text || resp.statusText),
      );
    }
    return parsed as T;
  }

  async listProjects(includeArchived = false): Promise<ProjectSummary[]> {
    const qs = includeArchived ? "?include_archived=true" : "";
    const data = await this.requestJson<{ projects: ProjectSummary[] }>(`/api/v1/projects${qs}`);
    return data.projects;
  }

  async getProject(projectId: string): Promise<ProjectSummary> {
    const data = await this.requestJson<{ project: ProjectSummary }>(
      `/api/v1/projects/${encodeURIComponent(projectId)}`,
    );
    return data.project;
  }

  async listFolders(projectId: string): Promise<FolderSummary[]> {
    const data = await this.requestJson<{ folders: FolderSummary[] }>(
      `/api/v1/projects/${encodeURIComponent(projectId)}/folders`,
    );
    return data.folders;
  }

  async createFolder(
    projectId: string,
    name: string,
    parentId?: string | null,
  ): Promise<FolderSummary> {
    const data = await this.requestJson<{ folder: FolderSummary }>(
      `/api/v1/projects/${encodeURIComponent(projectId)}/folders`,
      {
        method: "POST",
        body: JSON.stringify({ name, parent_id: parentId ?? null }),
      },
    );
    return data.folder;
  }

  async listArtifacts(
    projectId: string,
    params: ListArtifactsParams = {},
  ): Promise<ArtifactSummary[]> {
    const sp = new URLSearchParams();
    if (params.folderId) sp.set("folder_id", params.folderId);
    if (params.category) sp.set("category", params.category);
    if (params.origin) sp.set("origin", params.origin);
    if (params.q) sp.set("q", params.q);
    if (params.limit !== undefined) sp.set("limit", String(params.limit));
    if (params.offset !== undefined) sp.set("offset", String(params.offset));
    const qs = sp.toString();
    const suffix = qs ? `?${qs}` : "";
    const data = await this.requestJson<{ artifacts: ArtifactSummary[] }>(
      `/api/v1/projects/${encodeURIComponent(projectId)}/artifacts${suffix}`,
    );
    return data.artifacts;
  }

  async getArtifact(artifactId: string): Promise<ArtifactDetail> {
    return this.requestJson<ArtifactDetail>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}`,
    );
  }

  async listVersions(artifactId: string): Promise<ArtifactVersionSummary[]> {
    const data = await this.requestJson<{ versions: ArtifactVersionSummary[] }>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/versions`,
    );
    return data.versions;
  }

  async readText(
    artifactId: string,
    params: { preferRendition?: string; offsetBytes?: number; maxBytes?: number } = {},
  ): Promise<ReadTextResult> {
    const sp = new URLSearchParams();
    if (params.preferRendition) sp.set("prefer_rendition", params.preferRendition);
    if (params.offsetBytes !== undefined) sp.set("offset_bytes", String(params.offsetBytes));
    if (params.maxBytes !== undefined) sp.set("max_bytes", String(params.maxBytes));
    const qs = sp.toString();
    const suffix = qs ? `?${qs}` : "";
    return this.requestJson<ReadTextResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/text${suffix}`,
    );
  }

  async getPreviewUrl(artifactId: string, ttlSecs?: number): Promise<PresignedUrlResult> {
    return this.requestJson<PresignedUrlResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/preview-url`,
      {
        method: "POST",
        body: JSON.stringify(ttlSecs !== undefined ? { ttl_secs: ttlSecs } : {}),
      },
    );
  }

  async getDownloadUrl(artifactId: string, ttlSecs?: number): Promise<PresignedUrlResult> {
    return this.requestJson<PresignedUrlResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/download-url`,
      {
        method: "POST",
        body: JSON.stringify(ttlSecs !== undefined ? { ttl_secs: ttlSecs } : {}),
      },
    );
  }

  /**
   * Direct-to-S3 upload flow using SHA-256 tenant-internal deduplication.
   * Skips the PUT upload completely when `uploads/init` returns `upload_mode: "deduplicated"`.
   */
  async uploadFile(params: UploadFileParams): Promise<UploadMutationResult> {
    const sha256 = await sha256Hex(params.bytes);
    const mimeType = params.mimeType ?? "application/octet-stream";
    const sizeBytes = params.bytes.byteLength;
    const pid = encodeURIComponent(params.projectId);

    const init = await this.requestJson<InitUploadResult>(`/api/v1/projects/${pid}/uploads/init`, {
      method: "POST",
      body: JSON.stringify({
        name: params.name,
        sha256,
        size_bytes: sizeBytes,
        mime_type: mimeType,
        folder_id: params.folderId ?? null,
        artifact_id: params.artifactId ?? null,
      }),
    });

    let skippedPut = true;
    if (init.upload_mode === "direct_s3" && init.upload_url) {
      skippedPut = false;
      const bodyCopy = new Uint8Array(params.bytes.byteLength);
      bodyCopy.set(params.bytes);
      const putResp = await this.fetchImpl(init.upload_url, {
        method: "PUT",
        headers: { "Content-Type": mimeType },
        body: bodyCopy,
      });
      if (!putResp.ok) {
        throw new FilebaseApiError(
          putResp.status,
          "s3_put_failed",
          `direct S3 upload failed: ${putResp.status} ${putResp.statusText}`,
        );
      }
    }

    const done = await this.requestJson<UploadMutationResult>(
      `/api/v1/projects/${pid}/uploads/complete`,
      {
        method: "POST",
        body: JSON.stringify({
          name: params.name,
          sha256,
          size_bytes: sizeBytes,
          mime_type: mimeType,
          folder_id: params.folderId ?? null,
          artifact_id: params.artifactId ?? null,
          origin: params.origin,
          category: params.category,
          tags: params.tags ?? [],
          dsh_session_id: params.dshSessionId,
          agent_run_id: params.agentRunId,
          prompt_ref: params.promptRef,
          sync_to_openviking: params.syncToOpenViking,
          comment: params.comment ?? "",
        }),
      },
    );

    return {
      ...done,
      skippedPut,
    };
  }

  async saveAgentOutput(
    projectId: string,
    params: SaveAgentOutputParams,
  ): Promise<UploadMutationResult> {
    return this.requestJson<UploadMutationResult>(
      `/api/v1/projects/${encodeURIComponent(projectId)}/agent-outputs`,
      {
        method: "POST",
        body: JSON.stringify(params),
      },
    );
  }

  async softDelete(artifactId: string): Promise<DeleteRestoreResult> {
    return this.requestJson<DeleteRestoreResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}`,
      { method: "DELETE" },
    );
  }

  async restore(artifactId: string): Promise<DeleteRestoreResult> {
    return this.requestJson<DeleteRestoreResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/restore`,
      { method: "POST" },
    );
  }

  async listRenditions(artifactId: string): Promise<RenditionSummary[]> {
    const data = await this.requestJson<{ renditions: RenditionSummary[] }>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/renditions`,
    );
    return data.renditions;
  }

  async getRenditionPreviewUrl(
    artifactId: string,
    renditionId: string,
    ttlSecs?: number,
  ): Promise<PresignedUrlResult> {
    return this.requestJson<PresignedUrlResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/renditions/${encodeURIComponent(renditionId)}/preview-url`,
      {
        method: "POST",
        body: JSON.stringify(ttlSecs !== undefined ? { ttl_secs: ttlSecs } : {}),
      },
    );
  }

  async requestRendition(
    artifactId: string,
    kind: RenditionKind,
    parserEngine?: string,
  ): Promise<RenditionSummary> {
    const data = await this.requestJson<{ rendition: RenditionSummary }>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/renditions`,
      {
        method: "POST",
        body: JSON.stringify({ kind, parser_engine: parserEngine }),
      },
    );
    return data.rendition;
  }

  async openWopiSession(
    artifactId: string,
    mode: "view" | "edit" = "view",
  ): Promise<WopiSessionResult> {
    return this.requestJson<WopiSessionResult>(
      `/api/v1/artifacts/${encodeURIComponent(artifactId)}/wopi-session`,
      {
        method: "POST",
        body: JSON.stringify({ mode }),
      },
    );
  }
}
