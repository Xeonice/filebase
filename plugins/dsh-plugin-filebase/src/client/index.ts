export { FilebaseApiError, FilebaseClient, sha256Hex } from "./api.js";
export type { ListArtifactsParams, UploadFileParams } from "./api.js";
export { filterMentionCandidates, formatArtifactMention, parseMentionQuery } from "./mention.js";
export type { MentionQueryMatch } from "./mention.js";
export {
  createLibraryController,
  renderArtifactLibraryHtml,
  renderDualPanePdfMarkdownHtml,
  renderMediaTranscriptPlayerHtml,
  renderPreviewPaneHtml,
  renderProjectMountBarHtml,
} from "./ui.js";
export type { LibraryController, LibraryState } from "./ui.js";
export { findActiveCueIndex, parseTranscriptCues } from "./transcript.js";
export type { TranscriptCue } from "./transcript.js";

export type {
  ArtifactDetail,
  ArtifactSummary,
  ArtifactVersionSummary,
  Capability,
  DeleteRestoreResult,
  DlpPolicy,
  FilebaseClientOptions,
  FilebasePluginConfig,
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

/** Minimal browser Cordis context shape; verified against deployed DSH packages at integration. */
export interface CordisClientContext {
  slots?: { register?: (slotName: string, entry: unknown) => void };
  sidebarRightTabs?: { register?: (tab: unknown) => void };
}

export const name = "filebase-client";

/**
 * Browser half entrypoint (`./client`).
 * Binds verified DSH slot names (`sidebar.panellist`, `sidebar.right.pane.tab`,
 * `ctx.sidebarRightTabs.register`) when hosted inside DSH; gracefully no-ops otherwise.
 */
export function apply(ctx: CordisClientContext): void {
  ctx.slots?.register?.("sidebar.panellist", {
    id: "filebase.library",
    title: "Filebase Library",
  });
  ctx.sidebarRightTabs?.register?.({
    id: "filebase.preview",
    title: "Artifact Preview",
  });
}
