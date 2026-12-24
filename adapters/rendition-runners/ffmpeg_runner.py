"""FFmpeg CPU runner adapter (thumbnail / transcoded_mp4 / keyframes)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Tuple

from common import serve_runner

VERSION = "ffmpeg-adapter-0.1.0"
TINY_WEBP = (
    b"RIFF$\x00\x00\x00WEBPVP8 \x18\x00\x00\x000\x01\x00\x9d\x01*"
    b"\x01\x00\x01\x00\x02\x004%\xa4\x00\x03p\x00\xfe\xfb\x94\x00\x00"
)


def handle_job(job: dict, in_path: str, out_path: str) -> Tuple[str, dict]:
    mode = os.environ.get("RUNNER_MODE", "cli").lower()
    kind = job.get("kind", "thumbnail")

    if mode == "mock":
        if kind == "thumbnail":
            with open(out_path, "wb") as f:
                f.write(TINY_WEBP)
        elif kind == "keyframes":
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump({"keyframes": [0.0, 5.0, 10.0]}, f)
        else:
            shutil.copyfile(in_path, out_path)
        return "ready", {"mode": "mock", "kind": kind}

    if shutil.which("ffmpeg") is None:
        return "skipped", {"reason": "ffmpeg_binary_not_installed"}

    if kind == "thumbnail":
        max_w = int(job.get("options", {}).get("max_width", 640))
        cmd = [
            "ffmpeg",
            "-y",
            "-i",
            in_path,
            "-frames:v",
            "1",
            "-vf",
            f"scale='min({max_w},iw)':-1",
            out_path,
        ]
    elif kind == "transcoded_mp4":
        cmd = [
            "ffmpeg",
            "-y",
            "-i",
            in_path,
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-c:a",
            "aac",
            "-movflags",
            "+faststart",
            out_path,
        ]
    else:
        return "skipped", {"reason": f"unsupported_ffmpeg_kind:{kind}"}

    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return "ready", {"mode": "cli", "kind": kind}


if __name__ == "__main__":
    serve_runner("ffmpeg-runner", VERSION, handle_job, default_port=8000)
