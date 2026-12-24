# Filebase

为 **DeepSeek Harness（DSH）** 打造的**单机私有化纯引擎产物与资料存储空间**。

- **上层控制面**：唯一 SSO/OIDC 身份认证与 Project 级多租户 RBAC 真源。
- **OpenViking**：记忆与上下文引擎（`viking://`、L0/L1/L2、语义检索、Skills）。
- **filebase（本仓库）**：纯粹的文件与产物真源（SSOT）、Collabora Online WOPI 协同编辑、本机 GPU 派生解析（MinerU + Docling）与轻量只追加审计。

完整架构规划见 [docs/README.md](./docs/README.md) 与可浏览器直接打开的 [docs/architecture-report.html](./docs/architecture-report.html)。

---

## 快速启动

### 1. 本地研发校验（Rust + DSH 插件）

```bash
# Rust Workspace 校验与测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# DSH Cordis 插件构建与测试
pnpm install
pnpm --filter @filebase/dsh-plugin-filebase build
pnpm --filter @filebase/dsh-plugin-filebase test
```

### 2. 单机 Docker Compose 启动（核心 6 容器 + 反代）

```bash
cd deploy/docker-compose
cp .env.example .env
# 生产部署前请务必修改 .env 中的密钥、域名，并在 ./fonts 下放入开源中文字体
docker compose up -d
```

### 3. Linux ≥16 GB GPU 宿主机（默认叠加启用 MinerU + Docling）

```bash
cd deploy/docker-compose
# 提前将离线模型权重放到 ./models/
docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d
```

可选 Profile：`--profile media`（启用 `ffmpeg-runner`）、`--profile av`（启用 `clamav`）。

### 4. 备份、还原、巡检与离线打包

```bash
# 挂载目录模式（路径通过 .env 中 FILEBASE_BACKUP_DIR 配置，默认 ./backups）
./deploy/offline/backup.sh
./deploy/offline/restore.sh ./backups/<timestamp>

# 月度审计归档（gzip CSV + SHA-256）与日常 4 项巡检
./deploy/offline/archive-audit.sh --month 2026-12
./deploy/offline/doctor.sh

# 全离线镜像打包与导入（可选 --with-gpu / --with-media / --with-plugin）
./deploy/offline/pack-offline.sh ./filebase-offline-images.tar.gz --with-gpu --with-plugin
./deploy/offline/load-offline.sh ./filebase-offline-images.tar.gz
```

---

## 仓库结构

| 目录 | 说明 |
| :--- | :--- |
| `crates/filebase-core` | 配置、错误类型、领域模型、`Capability` / `WOPI` JWT 鉴权 |
| `crates/filebase-storage` | RustFS S3 租户隔离对象键、预签名直传/下载、Range 与流式 SHA-256 |
| `crates/filebase-engine` | 项目/目录/资料/版本/派生件/DLP/审计核心引擎 |
| `crates/filebase-wopi` | Collabora Online WOPI 协议实现与 PG+Redis 互斥锁状态机 |
| `crates/filebase-mcp` | 无状态 Streamable HTTP `rmcp` MCP 工具服务 |
| `crates/filebase-server` | Axum HTTP 服务入口（REST、`/wopi`、`/mcp`、`--migrate-only`、`--healthcheck`） |
| `crates/filebase-worker` | Outbox 轮询、OpenViking 同步与对账、`gpu_semaphore = 1` 串行派生件调度 |
| `migrations/` | PostgreSQL 初始化迁移（9 张核心表 + 按月分区 `audit_events`） |
| `adapters/rendition-runners/` | MinerU / Docling / FFmpeg 零中转 HTTP 参考适配器与 Dockerfile |
| `plugins/dsh-plugin-filebase/` | DSH Cordis 插件（直传、挂载栏、`@` 引用、WOPI iframe、双栏/字幕预览） |
| `deploy/docker-compose/` | 单机 Compose 编排、GPU 叠加编排、Caddy 网关与 `.env.example` |
| `deploy/offline/` | 备份、清空还原、月度审计归档、日常巡检与离线镜像打包/导入脚本 |
| `docs/` | 完整架构设计文档与交互式 HTML 报告 |

---

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
