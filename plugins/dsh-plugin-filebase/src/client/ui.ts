import type {
  ArtifactDetail,
  ArtifactSummary,
  PresignedUrlResult,
  ProjectSummary,
  SaveAgentOutputParams,
  UploadMutationResult,
  WopiSessionResult,
} from "../types.js";
import type { FilebaseClient } from "./api.js";
import { findActiveCueIndex, type TranscriptCue } from "./transcript.js";

export interface LibraryState {
  projects: ProjectSummary[];
  mountedProjectIds: string[];
  artifactsByProject: Record<string, ArtifactSummary[]>;
  selectedArtifactId: string | null;
  loading: boolean;
  error: string | null;
}

export interface LibraryController {
  getState(): LibraryState;
  loadProjects(): Promise<ProjectSummary[]>;
  mountProject(projectId: string): Promise<ArtifactSummary[]>;
  unmountProject(projectId: string): void;
  refreshProject(projectId: string): Promise<ArtifactSummary[]>;
  selectArtifact(artifactId: string | null): void;
  archiveAgentOutput(
    projectId: string,
    params: SaveAgentOutputParams,
  ): Promise<UploadMutationResult>;
}

/**
 * Framework-agnostic state controller for the DSH sidebar library,
 * project mount bar, right-pane preview, and agent-output archiving actions.
 */
export function createLibraryController(client: FilebaseClient): LibraryController {
  const state: LibraryState = {
    projects: [],
    mountedProjectIds: [],
    artifactsByProject: {},
    selectedArtifactId: null,
    loading: false,
    error: null,
  };

  return {
    getState(): LibraryState {
      return {
        ...state,
        projects: [...state.projects],
        mountedProjectIds: [...state.mountedProjectIds],
        artifactsByProject: { ...state.artifactsByProject },
      };
    },

    async loadProjects(): Promise<ProjectSummary[]> {
      state.loading = true;
      state.error = null;
      try {
        state.projects = await client.listProjects();
        return [...state.projects];
      } catch (err) {
        state.error = err instanceof Error ? err.message : String(err);
        throw err;
      } finally {
        state.loading = false;
      }
    },

    async mountProject(projectId: string): Promise<ArtifactSummary[]> {
      if (!state.mountedProjectIds.includes(projectId)) {
        state.mountedProjectIds = [...state.mountedProjectIds, projectId];
      }
      return this.refreshProject(projectId);
    },

    unmountProject(projectId: string): void {
      state.mountedProjectIds = state.mountedProjectIds.filter((id) => id !== projectId);
    },

    async refreshProject(projectId: string): Promise<ArtifactSummary[]> {
      state.loading = true;
      state.error = null;
      try {
        const list = await client.listArtifacts(projectId);
        state.artifactsByProject = {
          ...state.artifactsByProject,
          [projectId]: list,
        };
        return list;
      } catch (err) {
        state.error = err instanceof Error ? err.message : String(err);
        throw err;
      } finally {
        state.loading = false;
      }
    },

    selectArtifact(artifactId: string | null): void {
      state.selectedArtifactId = artifactId;
    },

    async archiveAgentOutput(
      projectId: string,
      params: SaveAgentOutputParams,
    ): Promise<UploadMutationResult> {
      const saved = await client.saveAgentOutput(projectId, params);
      const current = state.artifactsByProject[projectId] ?? [];
      state.artifactsByProject = {
        ...state.artifactsByProject,
        [projectId]: [saved.artifact, ...current],
      };
      return saved;
    },
  };
}

export function renderProjectMountBarHtml(
  projects: ProjectSummary[],
  mountedProjectIds: string[],
): string {
  const mountedSet = new Set(mountedProjectIds);
  const chips = projects
    .map((p) => {
      const active = mountedSet.has(p.id);
      return `<button type="button" data-project-id="${escapeHtml(p.id)}" data-mounted="${active ? "true" : "false"}">${active ? "● " : "○ "}${escapeHtml(p.name)}</button>`;
    })
    .join("");
  return `<div class="filebase-mount-bar" role="toolbar" aria-label="Mounted projects">${chips || "<span>No projects</span>"}</div>`;
}

export function renderArtifactLibraryHtml(
  artifacts: ArtifactSummary[],
  selectedArtifactId: string | null,
): string {
  if (artifacts.length === 0) {
    return `<div class="filebase-library-empty">No artifacts in this project.</div>`;
  }
  const items = artifacts
    .map((art) => {
      const selected = art.id === selectedArtifactId;
      const badge = art.origin === "agent_output" ? "agent" : art.category;
      const ready = (art.renditions ?? [])
        .filter((r) => r.status === "ready")
        .map((r) => escapeHtml(r.kind))
        .join(", ");
      const meta = ready ? `${escapeHtml(badge)} · ${ready}` : escapeHtml(badge);
      return `<li data-artifact-id="${escapeHtml(art.id)}" aria-selected="${selected ? "true" : "false"}"><strong>${escapeHtml(art.name)}</strong><span>${meta}</span></li>`;
    })
    .join("");
  return `<ul class="filebase-library-list">${items}</ul>`;
}

export function renderPreviewPaneHtml(
  detail: ArtifactDetail,
  previewUrl: PresignedUrlResult | null,
  collaboraEnabled = false,
  wopiSession?: WopiSessionResult | null,
): string {
  const { artifact, current_version: version, renditions } = detail;
  const renditionList =
    renditions.length === 0
      ? "<span>None</span>"
      : renditions
          .map((r) => `<span>${escapeHtml(r.kind)} (${escapeHtml(r.status)})</span>`)
          .join(" ");
  const dlpAllow = artifact.dlp_policy?.allow_download !== false;
  let editorSection: string;
  if (collaboraEnabled && wopiSession) {
    const frameName = `filebase-wopi-frame-${escapeHtml(artifact.id)}`;
    const modeLabel = wopiSession.can_write ? "edit" : "view";
    editorSection = [
      `<div class="filebase-wopi-container" data-mode="${modeLabel}">`,
      `<form method="POST" action="${escapeHtml(wopiSession.editor_url)}" target="${frameName}" class="filebase-wopi-form" style="display:none">`,
      `<input type="hidden" name="access_token" value="${escapeHtml(wopiSession.access_token)}" />`,
      `<input type="hidden" name="access_token_ttl" value="${String(wopiSession.access_token_ttl_ms)}" />`,
      `</form>`,
      `<iframe name="${frameName}" title="${escapeHtml(artifact.name)}" class="filebase-wopi-iframe" sandbox="allow-scripts allow-same-origin allow-forms allow-popups"></iframe>`,
      `</div>`,
    ].join("");
  } else if (collaboraEnabled) {
    editorSection = `<div class="filebase-wopi-placeholder">Collabora Online session not opened yet.</div>`;
  } else {
    editorSection = `<div class="filebase-wopi-placeholder">Collabora Online (WOPI) editing is disabled.</div>`;
  }
  const previewLink = previewUrl
    ? `<a href="${escapeHtml(previewUrl.url)}" target="_blank" rel="noopener noreferrer">Open presigned preview</a>`
    : `<span>No preview URL generated</span>`;
  return [
    `<section class="filebase-preview-pane" data-artifact-id="${escapeHtml(artifact.id)}">`,
    `<header><h3>${escapeHtml(artifact.name)}</h3><span>${escapeHtml(artifact.origin)} / ${escapeHtml(artifact.category)}</span></header>`,
    `<div>Version: ${version ? `v${version.version_no} (${escapeHtml(version.mime_type)}, ${version.size_bytes} bytes)` : "none"}</div>`,
    `<div>Download policy: ${dlpAllow ? "allowed" : "blocked by DLP"}</div>`,
    `<div>Renditions: ${renditionList}</div>`,
    `<div>${previewLink}</div>`,
    editorSection,
    `</section>`,
  ].join("");
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatSecLabel(sec: number): string {
  const safe = Math.max(0, Math.floor(sec));
  const mins = Math.floor(safe / 60);
  const rem = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

export function renderDualPanePdfMarkdownHtml(
  detail: ArtifactDetail,
  pdfPreviewUrl: string | null,
  markdownText: string | null,
  activeView: "split" | "pdf" | "markdown" = "split",
): string {
  const { artifact } = detail;
  const pdfPane = pdfPreviewUrl
    ? `<iframe src="${escapeHtml(pdfPreviewUrl)}" title="${escapeHtml(artifact.name)} PDF" class="filebase-pdf-frame"></iframe>`
    : `<div class="filebase-pdf-empty">No PDF preview URL available.</div>`;
  const mdPane =
    markdownText !== null
      ? `<pre class="filebase-markdown-pane">${escapeHtml(markdownText)}</pre>`
      : `<div class="filebase-markdown-empty">parsed_markdown rendition is not ready yet.</div>`;
  return [
    `<section class="filebase-dual-pane" data-artifact-id="${escapeHtml(artifact.id)}" data-view="${activeView}">`,
    `<div class="filebase-dual-pane-tabs" role="tablist">`,
    `<button type="button" data-view="split" aria-selected="${activeView === "split" ? "true" : "false"}">Split</button>`,
    `<button type="button" data-view="pdf" aria-selected="${activeView === "pdf" ? "true" : "false"}">PDF</button>`,
    `<button type="button" data-view="markdown" aria-selected="${activeView === "markdown" ? "true" : "false"}">Markdown</button>`,
    `</div>`,
    `<div class="filebase-dual-pane-body">`,
    activeView === "markdown" ? "" : `<div class="filebase-pane-left">${pdfPane}</div>`,
    activeView === "pdf" ? "" : `<div class="filebase-pane-right">${mdPane}</div>`,
    `</div>`,
    `</section>`,
  ].join("");
}

export function renderMediaTranscriptPlayerHtml(
  detail: ArtifactDetail,
  mediaUrl: string,
  cues: TranscriptCue[],
  mediaKind: "audio" | "video",
  activeTimeSec = 0,
): string {
  const { artifact } = detail;
  const tag = mediaKind === "video" ? "video" : "audio";
  const activeIdx = findActiveCueIndex(cues, activeTimeSec);
  const cueItems =
    cues.length === 0
      ? `<li class="filebase-cue-empty">No transcript cues available.</li>`
      : cues
          .map((cue, idx) => {
            const current = idx === activeIdx ? ` aria-current="true"` : "";
            return `<li data-seek-sec="${cue.startSec}"${current}><time>${formatSecLabel(cue.startSec)}</time><span>${escapeHtml(cue.text)}</span></li>`;
          })
          .join("");
  return [
    `<section class="filebase-media-player" data-artifact-id="${escapeHtml(artifact.id)}" data-kind="${mediaKind}">`,
    `<${tag} controls preload="metadata" src="${escapeHtml(mediaUrl)}" class="filebase-media-element"></${tag}>`,
    `<ul class="filebase-transcript-cues" aria-label="Transcript">${cueItems}</ul>`,
    `</section>`,
  ].join("");
}
