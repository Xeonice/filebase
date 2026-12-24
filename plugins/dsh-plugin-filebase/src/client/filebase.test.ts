import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  FilebaseApiError,
  FilebaseClient,
  createLibraryController,
  filterMentionCandidates,
  findActiveCueIndex,
  formatArtifactMention,
  parseMentionQuery,
  parseTranscriptCues,
  renderArtifactLibraryHtml,
  renderDualPanePdfMarkdownHtml,
  renderMediaTranscriptPlayerHtml,
  renderPreviewPaneHtml,
  renderProjectMountBarHtml,
  sha256Hex,
} from "./index.js";
import type { ArtifactSummary } from "../types.js";

function makeResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("FilebaseClient", () => {
  it("computes SHA-256 hex digest using Web Crypto", async () => {
    const bytes = new TextEncoder().encode("hello filebase");
    const hex = await sha256Hex(bytes);
    assert.equal(hex.length, 64);
    assert.equal(hex, await sha256Hex(bytes));
  });

  it("uploads directly to S3 on new blob and skips PUT on deduplicated blob", async () => {
    const calls: string[] = [];
    let mode: "direct_s3" | "deduplicated" = "direct_s3";

    const fakeFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      calls.push(`${method} ${url}`);
      if (url.endsWith("/uploads/init")) {
        return makeResponse({
          upload_mode: mode,
          blob_exists: mode === "deduplicated",
          s3_key: "t/t_1/blobs/ab/abcd",
          sha256: "a".repeat(64),
          upload_url: mode === "direct_s3" ? "https://s3.local/put-url" : null,
          expires_in_secs: mode === "direct_s3" ? 900 : 0,
          max_upload_bytes: 2147483648,
        });
      }
      if (url === "https://s3.local/put-url") {
        return new Response("", { status: 200 });
      }
      if (url.endsWith("/uploads/complete")) {
        return makeResponse(
          {
            artifact: {
              id: "art-1",
              project_id: "proj-1",
              name: "spec.md",
              origin: "user_upload",
              category: "source",
              openviking_status: "disabled",
            },
            version: {
              id: "ver-1",
              tenant_id: "t_1",
              artifact_id: "art-1",
              version_no: 1,
              blob_id: "blob-1",
              size_bytes: 5,
              mime_type: "text/markdown",
              sha256: "a".repeat(64),
              source_kind: "upload",
              comment: "",
              created_by: "u_1",
              created_at: "2026-12-22T00:00:00Z",
            },
            deduplicated: mode === "deduplicated",
          },
          201,
        );
      }
      return makeResponse({ error: { code: "not_found", message: "unexpected" } }, 404);
    };

    const client = new FilebaseClient({
      baseUrl: "https://fb.local",
      getToken: () => "jwt-token",
      fetchImpl: fakeFetch,
    });

    const first = await client.uploadFile({
      projectId: "proj-1",
      name: "spec.md",
      bytes: new TextEncoder().encode("hello"),
      mimeType: "text/markdown",
    });
    assert.equal(first.deduplicated, false);
    assert.equal(first.skippedPut, false);
    assert.ok(calls.includes("PUT https://s3.local/put-url"));

    calls.length = 0;
    mode = "deduplicated";
    const second = await client.uploadFile({
      projectId: "proj-1",
      name: "spec-copy.md",
      bytes: new TextEncoder().encode("hello"),
      mimeType: "text/markdown",
    });
    assert.equal(second.deduplicated, true);
    assert.equal(second.skippedPut, true);
    assert.equal(calls.length, 2);
  });

  it("throws typed FilebaseApiError on HTTP failure", async () => {
    const client = new FilebaseClient({
      baseUrl: "https://fb.local",
      getToken: () => "jwt",
      fetchImpl: async () =>
        makeResponse({ error: { code: "forbidden", message: "download blocked by dlp" } }, 403),
    });
    await assert.rejects(
      () => client.getDownloadUrl("art-1"),
      (err: unknown) =>
        err instanceof FilebaseApiError && err.status === 403 && err.code === "forbidden",
    );
  });
});

describe("mention helpers", () => {
  const sample: ArtifactSummary[] = [
    {
      id: "111",
      project_id: "p1",
      name: "Q4-Report.pdf",
      origin: "user_upload",
      category: "source",
      openviking_status: "disabled",
      renditions: [{ id: "r1", kind: "parsed_markdown", status: "ready", parser_engine: "mineru" }],
    },
    {
      id: "222",
      project_id: "p1",
      name: "meeting-notes.mp4",
      origin: "user_upload",
      category: "source",
      openviking_status: "disabled",
      renditions: [{ id: "r2", kind: "transcript", status: "ready", parser_engine: "whisper" }],
    },
    {
      id: "333",
      project_id: "p1",
      name: "old.txt",
      origin: "user_upload",
      category: "source",
      openviking_status: "deleted",
      deleted_at: "2026-12-20T00:00:00Z",
    },
  ];

  it("parses @mentions and ignores email addresses", () => {
    assert.deepEqual(parseMentionQuery("Please review @Q4"), {
      start: 14,
      end: 17,
      rawQuery: "Q4",
    });
    assert.deepEqual(parseMentionQuery("Summarize @Q4#parsed_markdown"), {
      start: 10,
      end: 29,
      rawQuery: "Q4",
      renditionHint: "parsed_markdown",
    });
    assert.equal(parseMentionQuery("contact alice@example.com"), null);
  });

  it("filters deleted items and formats preferred rendition mention", () => {
    const filtered = filterMentionCandidates(sample, "");
    assert.equal(filtered.length, 2);
    assert.equal(formatArtifactMention(sample[0]), "@[Q4-Report.pdf](artifact:111#parsed_markdown)");
    assert.equal(formatArtifactMention(sample[1], "transcript"), "@[meeting-notes.mp4](artifact:222#transcript)");
  });
});

describe("library controller and renderers", () => {
  it("mounts projects, escapes HTML, and archives agent output", async () => {
    const client = new FilebaseClient({
      baseUrl: "https://fb.local",
      getToken: () => "jwt",
      fetchImpl: async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.endsWith("/projects")) {
          return makeResponse({
            projects: [
              {
                id: "p1",
                tenant_id: "t1",
                name: "<Acme>",
                description: "",
                sync_to_openviking_default: false,
              },
            ],
          });
        }
        if (url.endsWith("/artifacts")) {
          return makeResponse({ artifacts: [] });
        }
        if (url.endsWith("/agent-outputs")) {
          return makeResponse(
            {
              artifact: {
                id: "a-out",
                project_id: "p1",
                name: "summary.md",
                origin: "agent_output",
                category: "deliverable",
                openviking_status: "disabled",
              },
              version: {
                id: "v-1",
                tenant_id: "t1",
                artifact_id: "a-out",
                version_no: 1,
                blob_id: "b-1",
                size_bytes: 12,
                mime_type: "text/markdown",
                sha256: "b".repeat(64),
                source_kind: "agent_write",
                comment: "",
                created_by: "agent",
                created_at: "2026-12-22T00:00:00Z",
              },
              deduplicated: false,
            },
            201,
          );
        }
        return makeResponse({}, 404);
      },
    });

    const controller = createLibraryController(client);
    const projects = await controller.loadProjects();
    await controller.mountProject("p1");
    await controller.archiveAgentOutput("p1", {
      name: "summary.md",
      content_text: "# Done",
      dsh_session_id: "sess-1",
      agent_run_id: "run-1",
    });
    const state = controller.getState();
    assert.ok(renderProjectMountBarHtml(projects, state.mountedProjectIds).includes("&lt;Acme&gt;"));
    assert.ok(renderArtifactLibraryHtml(state.artifactsByProject.p1, "a-out").includes("summary.md"));
    const pane = renderPreviewPaneHtml(
      { artifact: state.artifactsByProject.p1[0], current_version: null, renditions: [] },
      null,
      false,
    );
    assert.ok(pane.includes("Collabora Online"));
  });

  it("opens a WOPI session and renders escaped Collabora iframe + hidden form", async () => {
    const client = new FilebaseClient({
      baseUrl: "https://fb.local",
      getToken: () => "jwt",
      fetchImpl: async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        assert.equal(init?.method, "POST");
        assert.ok(url.endsWith("/api/v1/artifacts/a-1/wopi-session"));
        assert.equal(init?.body, JSON.stringify({ mode: "edit" }));
        return makeResponse({
          artifact_id: "a-1",
          access_token: 'tok"<1>',
          access_token_ttl_ms: 1800000,
          wopi_src: "http://filebase-server:8080/wopi/files/a-1",
          editor_url: "https://fb.local/browser/dist/cool.html?WOPISrc=abc&permission=edit",
          can_write: true,
          dlp: { allow_download: false, allow_print: false, allow_copy: false },
        });
      },
    });
    const session = await client.openWopiSession("a-1", "edit");
    const html = renderPreviewPaneHtml(
      {
        artifact: {
          id: "a-1",
          project_id: "p-1",
          name: "doc.docx",
          origin: "user_upload",
          category: "source",
          openviking_status: "disabled",
        },
        current_version: null,
        renditions: [],
      },
      null,
      true,
      session,
    );
    assert.ok(html.includes('data-mode="edit"'));
    assert.ok(html.includes('name="access_token" value="tok&quot;&lt;1&gt;"'));
    assert.ok(html.includes('name="access_token_ttl" value="1800000"'));
    assert.ok(html.includes("<iframe name=\"filebase-wopi-frame-a-1\""));
  });

  it("lists renditions, parses transcripts, and renders dual-pane & media players", async () => {
    const client = new FilebaseClient({
      baseUrl: "https://fb.local",
      getToken: () => "jwt",
      fetchImpl: async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.endsWith("/artifacts/a-2/renditions") && (init?.method ?? "GET") === "GET") {
          return makeResponse({
            renditions: [
              { id: "r-1", kind: "transcript", status: "ready", parser_engine: "docling" },
            ],
          });
        }
        if (url.endsWith("/artifacts/a-2/renditions/r-1/preview-url")) {
          return makeResponse({
            artifact_id: "a-2",
            version_id: "v-1",
            version_no: 1,
            sha256: "c".repeat(64),
            mime_type: "video/mp4",
            size_bytes: 1024,
            url: "https://s3.local/media.mp4",
            expires_in_secs: 300,
          });
        }
        return makeResponse({}, 404);
      },
    });
    const list = await client.listRenditions("a-2");
    assert.equal(list.length, 1);
    const preview = await client.getRenditionPreviewUrl("a-2", "r-1");
    assert.equal(preview.url, "https://s3.local/media.mp4");

    const vttCues = parseTranscriptCues(
      "WEBVTT\n\n00:00.000 --> 00:04.500\nHello world\n\n00:04.500 --> 00:09.000\n<Second>",
    );
    assert.equal(vttCues.length, 2);
    assert.equal(findActiveCueIndex(vttCues, 5.0), 1);

    const mdCues = parseTranscriptCues("[00:10] Intro\n[01:00 - 01:05] Summary");
    assert.equal(mdCues.length, 2);
    assert.equal(mdCues[1].startSec, 60);

    const detail = {
      artifact: {
        id: "a-2",
        project_id: "p-1",
        name: "paper.pdf",
        origin: "user_upload" as const,
        category: "source" as const,
        openviking_status: "disabled" as const,
      },
      current_version: null,
      renditions: list,
    };
    const dualHtml = renderDualPanePdfMarkdownHtml(detail, "https://s3.local/p.pdf", "# <Title>", "split");
    assert.ok(dualHtml.includes("filebase-pdf-frame"));
    assert.ok(dualHtml.includes("# &lt;Title&gt;"));

    const mediaHtml = renderMediaTranscriptPlayerHtml(detail, preview.url, vttCues, "video", 5.0);
    assert.ok(mediaHtml.includes('preload="metadata"'));
    assert.ok(mediaHtml.includes('data-seek-sec="4.5" aria-current="true"'));
    assert.ok(mediaHtml.includes("&lt;Second&gt;"));
  });
});
