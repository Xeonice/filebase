import type { ArtifactSummary } from "../types.js";

export interface MentionQueryMatch {
  start: number;
  end: number;
  rawQuery: string;
  renditionHint?: "parsed_markdown" | "transcript";
}

const VALID_RENDITIONS = new Set(["parsed_markdown", "transcript"]);

/**
 * Detect an `@query` or `@query#rendition` token right before `cursorPos`.
 * Ignores email-like substrings (e.g. `user@example.com`).
 */
export function parseMentionQuery(
  input: string,
  cursorPos: number = input.length,
): MentionQueryMatch | null {
  const safeCursor = Math.max(0, Math.min(cursorPos, input.length));
  const prefix = input.slice(0, safeCursor);
  const match = /(^|[\s([{"'])@([^\s@]*)$/.exec(prefix);
  if (!match) {
    return null;
  }
  const token = match[2] ?? "";
  const atIndex = prefix.length - token.length - 1;
  const hashIdx = token.indexOf("#");
  if (hashIdx >= 0) {
    const rawQuery = token.slice(0, hashIdx);
    const hint = token.slice(hashIdx + 1);
    return {
      start: atIndex,
      end: safeCursor,
      rawQuery,
      renditionHint: VALID_RENDITIONS.has(hint)
        ? (hint as "parsed_markdown" | "transcript")
        : undefined,
    };
  }
  return {
    start: atIndex,
    end: safeCursor,
    rawQuery: token,
  };
}

export function filterMentionCandidates(
  artifacts: ArtifactSummary[],
  query: string,
  limit = 10,
): ArtifactSummary[] {
  const normalized = query.trim().toLowerCase();
  const active = artifacts.filter((a) => !a.deleted_at);
  if (!normalized) {
    return active.slice(0, limit);
  }
  const startsWith: ArtifactSummary[] = [];
  const includes: ArtifactSummary[] = [];
  for (const art of active) {
    const name = art.name.toLowerCase();
    if (name.startsWith(normalized)) {
      startsWith.push(art);
    } else if (
      name.includes(normalized) ||
      (art.tags ?? []).some((t) => t.toLowerCase().includes(normalized))
    ) {
      includes.push(art);
    }
  }
  return [...startsWith, ...includes].slice(0, limit);
}

export function formatArtifactMention(
  artifact: ArtifactSummary,
  preferredRendition?: "parsed_markdown" | "transcript",
): string {
  const readyRenditions = (artifact.renditions ?? []).filter((r) => r.status === "ready");
  let chosen: "parsed_markdown" | "transcript" | undefined;
  if (preferredRendition && readyRenditions.some((r) => r.kind === preferredRendition)) {
    chosen = preferredRendition;
  } else if (preferredRendition) {
    chosen = preferredRendition;
  } else if (readyRenditions.some((r) => r.kind === "parsed_markdown")) {
    chosen = "parsed_markdown";
  } else if (readyRenditions.some((r) => r.kind === "transcript")) {
    chosen = "transcript";
  }
  const suffix = chosen ? `#${chosen}` : "";
  return `@[${artifact.name}](artifact:${artifact.id}${suffix})`;
}
