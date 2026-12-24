"""Shared zero-proxy HTTP server harness for filebase rendition runners (stdlib only)."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import tempfile
import urllib.request
from typing import Callable, Tuple


OUTPUT_CONTENT_TYPES = {
    "parsed_markdown": "text/markdown; charset=utf-8",
    "transcript": "text/markdown; charset=utf-8",
    "pdf_preview": "application/pdf",
    "thumbnail": "image/webp",
    "transcoded_mp4": "video/mp4",
    "keyframes": "application/json",
}


def sha256_file(path: str) -> Tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def download_to_file(url: str, dst_path: str, timeout: int = 300) -> None:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dst_path, "wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)


def upload_file(url: str, src_path: str, content_type: str, timeout: int = 300) -> None:
    size = os.path.getsize(src_path)
    with open(src_path, "rb") as f:
        req = urllib.request.Request(
            url,
            data=f,
            method="PUT",
            headers={
                "Content-Type": content_type,
                "Content-Length": str(size),
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status not in (200, 201, 204):
                raise RuntimeError(f"S3 PUT failed with HTTP {resp.status}")


def release_cuda_cache() -> None:
    try:
        import torch  # type: ignore

        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    except Exception:
        pass


def serve_runner(
    service_name: str,
    version: str,
    handler_fn: Callable[[dict, str, str], Tuple[str, dict]],
    default_port: int = 8000,
) -> None:
    port = int(os.environ.get("RUNNER_PORT", str(default_port)))
    host = os.environ.get("RUNNER_BIND", "0.0.0.0")

    class RunnerHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            print(f"[{service_name}] {format % args}", flush=True)

        def _send_json(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": service_name,
                        "version": version,
                        "mode": os.environ.get("RUNNER_MODE", "cli"),
                    },
                )
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/v1/jobs":
                self._send_json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                job = json.loads(self.rfile.read(length).decode("utf-8"))
                input_url = job["input_url"]
                output_url = job["output_upload_url"]
                kind = job["kind"]
            except Exception as exc:
                self._send_json(400, {"status": "failed", "metadata": {"error": str(exc)}})
                return

            tmp_dir = tempfile.mkdtemp(prefix=f"{service_name}_")
            try:
                in_path = os.path.join(tmp_dir, "input.bin")
                out_path = os.path.join(tmp_dir, "output.bin")
                download_to_file(input_url, in_path)
                status, metadata = handler_fn(job, in_path, out_path)
                if status == "ready":
                    content_type = OUTPUT_CONTENT_TYPES.get(kind, "application/octet-stream")
                    upload_file(output_url, out_path, content_type)
                    digest, size_bytes = sha256_file(out_path)
                    self._send_json(
                        200,
                        {
                            "status": "ready",
                            "size_bytes": size_bytes,
                            "sha256": digest,
                            "parser_version": version,
                            "metadata": metadata,
                        },
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "status": status,
                            "parser_version": version,
                            "metadata": metadata,
                        },
                    )
            except Exception as exc:
                self._send_json(
                    500,
                    {
                        "status": "failed",
                        "parser_version": version,
                        "metadata": {"error": str(exc)},
                    },
                )
            finally:
                release_cuda_cache()
                shutil.rmtree(tmp_dir, ignore_errors=True)

    server = http.server.ThreadingHTTPServer((host, port), RunnerHandler)
    print(f"[{service_name}] listening on {host}:{port}", flush=True)
    server.serve_forever()
