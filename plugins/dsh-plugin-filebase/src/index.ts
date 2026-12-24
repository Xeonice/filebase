import type { FilebasePluginConfig } from "./types.js";

export type {
  ArtifactDetail,
  ArtifactSummary,
  ArtifactVersionSummary,
  Capability,
  CapabilityTokenClaims,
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
} from "./types.js";

export { FilebaseApiError, FilebaseClient, sha256Hex } from "./client/api.js";
export {
  filterMentionCandidates,
  formatArtifactMention,
  parseMentionQuery,
} from "./client/mention.js";
export { findActiveCueIndex, parseTranscriptCues } from "./client/transcript.js";
export type { TranscriptCue } from "./client/transcript.js";

/** Minimal Cordis context shape for DSH host integration (bind real @deepseek-ai/dsh types in M2). */
export interface CordisHostContext {
  logger?: { info: (msg: string, ...args: unknown[]) => void };
}

export const name = "filebase";

export function apply(ctx: CordisHostContext, config: FilebasePluginConfig): void {
  const normalizedBase = config.baseUrl.replace(/\/+$/, "");
  ctx.logger?.info?.(
    `[filebase] host plugin initialized (baseUrl=${normalizedBase}, mcp=${config.mcpEndpoint})`,
  );
}
