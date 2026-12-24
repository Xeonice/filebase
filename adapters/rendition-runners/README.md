# Rendition Runner 适配器契约与参考实现

`filebase-worker` 通过统一 HTTP 接口调度外部派生件执行器（MinerU / Docling / FFmpeg）：

```text
POST {runner_base_url}/v1/jobs
{
  "job_id": "<uuid>",
  "kind": "parsed_markdown" | "transcript" | "transcoded_mp4" | "thumbnail",
  "input_url": "<短效 RustFS 内网 Presigned GET URL>",
  "output_upload_url": "<短效 RustFS 内网 Presigned PUT URL>",
  "mime_type": "application/pdf",
  "options": { "ocr_lang": "ch,en", "extract_tables": true, "extract_formulas": true }
}
```

## 目录内容

- `common.py`：零第三方依赖（仅 Python stdlib）的 HTTP 服务外壳，负责 `/healthz`、流式下载 `input_url`、上传 `output_upload_url`、SHA-256 校验与 `torch.cuda.empty_cache()` 显存释放。
- `mineru_runner.py` + `Dockerfile.mineru`：扫描件 PDF / 公式 / 跨页表格 → `parsed_markdown`（挂载离线权重至 `/models`）。
- `docling_runner.py` + `Dockerfile.docling`：Office/PDF 解析与音视频 Whisper ASR → `transcript`（WebVTT 字幕）。
- `ffmpeg_runner.py` + `Dockerfile.ffmpeg`：图片/视频缩略图（WebP）、H.264/AAC `+faststart` 转码与关键帧 JSON。

## 本地契约调试

设置 `RUNNER_MODE=mock` 可在无 GPU/模型环境下直接运行契约验证：

```bash
RUNNER_MODE=mock RUNNER_PORT=18001 python3 adapters/rendition-runners/mineru_runner.py
```

## 约束要求

1. Runner 直接从 `input_url` 拉取源文件、完成后直接 PUT 回 `output_upload_url`（零中转大文件流）。
2. 返回 `{ "status": "ready" | "failed" | "skipped", "size_bytes": 1234, "sha256": "...", "parser_version": "...", "metadata": {} }`。
3. GPU Runner（MinerU / Docling）由 Worker 侧全局 `GPU_MAX_CONCURRENCY=1` 信号量串行调度，防 16 GB 单卡 OOM。
4. 生产离线环境需将模型权重提前下载至 `deploy/docker-compose/models/{mineru,docling}` 并设置 `RUNNER_MODE=cli`。
