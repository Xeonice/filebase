export interface TranscriptCue {
  startSec: number;
  endSec: number;
  text: string;
}

function parseTimestampSec(raw: string): number | null {
  const parts = raw.trim().split(":");
  if (parts.length !== 2 && parts.length !== 3) {
    return null;
  }
  const nums = parts.map((p) => Number(p.replace(",", ".")));
  if (nums.some((n) => !Number.isFinite(n) || n < 0)) {
    return null;
  }
  if (nums.length === 2) {
    return nums[0] * 60 + nums[1];
  }
  return nums[0] * 3600 + nums[1] * 60 + nums[2];
}

/**
 * Parse WebVTT cues (`MM:SS.mmm --> MM:SS.mmm`) or bracketed Markdown lines
 * (`[MM:SS.mmm - MM:SS.mmm] text` or `[MM:SS] text`) into sorted timeline cues.
 */
export function parseTranscriptCues(rawText: string): TranscriptCue[] {
  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  const cues: TranscriptCue[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line === "WEBVTT") {
      continue;
    }

    const vttMatch = /^(\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,3})?)\s*-->\s*(\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,3})?)/.exec(line);
    if (vttMatch) {
      const startSec = parseTimestampSec(vttMatch[1]);
      const endSec = parseTimestampSec(vttMatch[2]);
      const bodyLines: string[] = [];
      while (i + 1 < lines.length && lines[i + 1].trim() !== "") {
        i += 1;
        bodyLines.push(lines[i].trim());
      }
      if (startSec !== null && endSec !== null && bodyLines.length > 0) {
        cues.push({ startSec, endSec, text: bodyLines.join(" ") });
      }
      continue;
    }

    const mdRangeMatch = /^\[(\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,3})?)\s*[-–]\s*(\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,3})?)\]\s*(.+)$/.exec(line);
    if (mdRangeMatch) {
      const startSec = parseTimestampSec(mdRangeMatch[1]);
      const endSec = parseTimestampSec(mdRangeMatch[2]);
      if (startSec !== null && endSec !== null) {
        cues.push({ startSec, endSec, text: mdRangeMatch[3].trim() });
      }
      continue;
    }

    const mdSingleMatch = /^\[(\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,3})?)\]\s*(.+)$/.exec(line);
    if (mdSingleMatch) {
      const startSec = parseTimestampSec(mdSingleMatch[1]);
      if (startSec !== null) {
        cues.push({ startSec, endSec: startSec + 5, text: mdSingleMatch[2].trim() });
      }
    }
  }

  return cues;
}

export function findActiveCueIndex(cues: TranscriptCue[], currentTimeSec: number): number {
  if (!Number.isFinite(currentTimeSec)) {
    return -1;
  }
  for (let i = 0; i < cues.length; i += 1) {
    const cue = cues[i];
    if (currentTimeSec >= cue.startSec && currentTimeSec < cue.endSec) {
      return i;
    }
  }
  return -1;
}
