"""Docling + Whisper GPU runner adapter (Office/PDF markdown & audio/video transcript)."""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Tuple

from common import serve_runner

VERSION = "docling-adapter-0.1.0"


def handle_job(job: dict, in_path: str, out_path: str) -> Tuple[str, dict]:
    mode = os.environ.get("RUNNER_MODE", "cli").lower()
    kind = job.get("kind", "transcript")

    if mode == "mock":
        if kind == "transcript":
            text = (
                "WEBVTT\n\n"
                "00:00.000 --> 00:04.500\n"
                "欢迎审阅 Filebase 音视频转写字幕示例。\n\n"
                "00:04.500 --> 00:09.000\n"
                "本段内容由 Docling Whisper 适配器生成。\n"
            )
        else:
            text = f"# Parsed Document (Docling mock)\n\njob_id: `{job.get('job_id')}`\n"
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text)
        return "ready", {"mode": "mock", "kind": kind}

    if kind == "transcript":
        if shutil.which("whisper") is None:
            return "skipped", {"reason": "whisper_binary_not_installed"}
        out_dir = f"{out_path}_dir"
        os.makedirs(out_dir, exist_ok=True)
        model_dir = os.environ.get("DOCLING_MODEL_DIR", "/models")
        cmd = [
            "whisper",
            in_path,
            "--model_dir",
            model_dir,
            "--output_format",
            "vtt",
            "--output_dir",
            out_dir,
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        vtt_path = os.path.join(out_dir, "input.vtt")
        if not os.path.exists(vtt_path):
            return "failed", {"reason": "whisper_produced_no_vtt"}
        shutil.copyfile(vtt_path, out_path)
        return "ready", {"mode": "cli", "format": "vtt"}

    if shutil.which("docling") is None:
        return "skipped", {"reason": "docling_binary_not_installed"}
    out_dir = f"{out_path}_dir"
    os.makedirs(out_dir, exist_ok=True)
    cmd = ["docling", "--to", "md", "--output", out_dir, in_path]
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    md_path = os.path.join(out_dir, "input.md")
    if not os.path.exists(md_path):
        return "failed", {"reason": "docling_produced_no_markdown"}
    shutil.copyfile(md_path, out_path)
    return "ready", {"mode": "cli", "format": "markdown"}


if __name__ == "__main__":
    serve_runner("docling-runner", VERSION, handle_job, default_port=8000)
