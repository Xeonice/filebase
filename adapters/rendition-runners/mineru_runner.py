"""MinerU GPU runner adapter (scanned PDF / formula / table -> parsed_markdown)."""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
from typing import Tuple

from common import serve_runner

VERSION = "mineru-adapter-0.1.0"


def handle_job(job: dict, in_path: str, out_path: str) -> Tuple[str, dict]:
    mode = os.environ.get("RUNNER_MODE", "cli").lower()
    if mode == "mock":
        text = (
            f"# Parsed Markdown (MinerU mock)\n\n"
            f"- job_id: `{job.get('job_id')}`\n"
            f"- mime_type: `{job.get('mime_type')}`\n"
            f"- source_bytes: {os.path.getsize(in_path)}\n"
        )
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text)
        return "ready", {"mode": "mock", "ocr_lang": job.get("options", {}).get("ocr_lang", "ch,en")}

    if shutil.which("mineru") is None:
        return "skipped", {"reason": "mineru_binary_not_installed"}

    out_dir = f"{out_path}_dir"
    os.makedirs(out_dir, exist_ok=True)
    cmd = ["mineru", "-p", in_path, "-o", out_dir]
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    md_files = sorted(glob.glob(os.path.join(out_dir, "**", "*.md"), recursive=True))
    if not md_files:
        return "failed", {"reason": "mineru_produced_no_markdown"}
    shutil.copyfile(md_files[0], out_path)
    return "ready", {"mode": "cli", "source_md": os.path.basename(md_files[0])}


if __name__ == "__main__":
    serve_runner("mineru-runner", VERSION, handle_job, default_port=8000)
