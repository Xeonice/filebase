# 离线 GPU 模型权重目录

在启用 `docker-compose.gpu.yml` 的断网 GPU 宿主机上，请预先将模型权重放入以下只读挂载目录：

- `./mineru/`：MinerU OCR / 版面分析 / 公式识别权重
- `./docling/`：Docling 与 Whisper ASR 权重

启动时容器严禁访问外网 HuggingFace 拉取权重。
