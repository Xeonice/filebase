# 01. 整体架构与技术选型（最终定稿）

## 1. 业务背景与产品形态

团队已经选定 **OpenViking** 负责 **DSH（DeepSeek Harness）** 的整体记忆与上下文管理，并且**上层已有统一控制面**负责登录认证、多租户管理与 Project 级 RBAC 授权。在此前提下，`filebase` 与 OpenViking 保持完全对称的**纯引擎（Pure Engine）**定位，专精于**原始资料与 Agent 产出物的存储、版本、协同编辑与派生解析**。

产品交互形态对标 **Claude Projects**，并强化**双向产物闭环**：

- **按项目/合集组织（Project-Centric Space）**：每个 Project 作为逻辑容器管理目录树、默认 DLP 策略及是否同步至 OpenViking 的开关。
- **双向文件流（Bidirectional Artifact Flow）**：
  - **上行输入资料（`user_upload` / `source`）**：Markdown、代码、Word/PPT/Excel、重度复杂 PDF（论文、扫描件 OCR、财报与合同跨页表格）、图片、音频、视频。
  - **下行交付产物（`agent_output` / `deliverable`）**：DSH Agent 在会话中生成的报告、方案、代码包、导出图表等，归档回指定 Project，并绑定 `dsh_session_id` 与 `agent_run_id` 便于溯源审计。
- **DSH 对话内无缝操作**：会话顶栏一键挂载 Project、输入框 `@` 引用单文件或派生件、右侧停靠栏在线预览全格式文件或打开 **Collabora Online** 协同编辑。

---

## 2. 四方对称架构与边界划分

系统清晰划分为 **上层控制面（唯一身份与 RBAC 真源）**、**DSH 交互与执行层**、**`filebase` 产物存储纯引擎**、**OpenViking 记忆上下文纯引擎**四块。

```mermaid
flowchart TB
    CP["上层控制面 (唯一 SSO / 租户 / Project RBAC 真源)"]
    DSH["DSH (Web UI Cordis 插件 + Agent Runtime)"]

    subgraph Filebase["filebase 纯引擎产物存储空间 (单机 Docker Compose)"]
        direction TB
        API["filebase-server (Rust: REST / wopi / rmcp)"]
        Worker["filebase-worker (Rust: Outbox 轮询与调度)"]
        PG["PostgreSQL 16 (9 张核心表 + 分区审计)"]
        Redis["Redis 7 (WOPI 锁 / jti 吊销 / 限流)"]
        S3["RustFS S3 对象存储 (禁用 MinIO CE)"]
        Collab["Collabora Online (MPL 2.0 + 中文字体)"]
        GPU["本机 GPU 解析器 (MinerU + Docling, 串行限流)"]

        API --> PG
        API --> Redis
        API --> S3
        Collab <-->|"内网 WOPI HTTP"| API
        Worker --> PG
        Worker --> S3
        Worker --> GPU
    end

    OV["OpenViking 纯引擎 (viking:// L0/L1/L2 + 记忆)"]

    CP -->|"Trusted 头 / 签发短效 Capability JWT"| API
    CP -->|"Trusted 头 (X-OpenViking-Account/User)"| OV
    DSH -->|"Capability JWT (REST / /mcp)"| API
    DSH <-->|"记忆与上下文检索 (viking://)"| OV
    DSH -->|"Presigned URL 直传与 Range 播放"| S3
    Worker -->|"Outbox 单向推送派生 MD / 删除清理"| OV
```

### 四方职责边界矩阵

| 能力域 | 上层控制面 | DSH（宿主与 Agent） | `filebase`（纯引擎 SSOT） | OpenViking（纯引擎上下文） |
| :--- | :--- | :--- | :--- | :--- |
| SSO 登录、租户与成员管理 | **核心负责（唯一真源）** | 透传会话态 | 不负责（仅存 `tenant_id`） | 不负责（仅认 Account/User） |
| Project 级 RBAC 授权裁决 | **核心负责并签发 JWT** | 会话态挂载范围限制 | 仅验签执行 Capability | 按租户边界隔离 |
| 项目目录树、原文件与版本 | 仅持有项目 ID 映射 | UI 入口与 `@` 引用 | **核心负责（SSOT）** | 不作为大文件真源 |
| Office 协同与全格式预览 | 不负责 | 右侧栏嵌入 iframe | **核心负责（Collabora WOPI）** | 不负责 |
| 重度 PDF OCR / 音视频转写 | 不负责 | 不负责 | **本机 GPU 仅产 MD/字幕派生件** | 消费干净文本 |
| 审计日志 | 统一审计中心汇聚 | 透传 `session_id`/`run_id` | **轻量只追加 `audit_events` + 回调** | 不负责 |
| 记忆、Skills 与语义向量检索 | 不负责 | 运行时调用 | **明确不做（禁向量库）** | **核心负责** |

> **关键约束**：`filebase` 的数据库与存储中**严禁引入** Qdrant、Milvus、pgvector 等向量数据库，也不建设独立的语义切片、RAG 问答服务或用户/角色管理系统。

---

## 3. 核心技术栈选型

### 3.1 控制面：`filebase-server` 与 `filebase-worker`（Rust）

遵循团队「能走 Rust 就走 Rust」的偏好，去掉 `openidconnect` 与 RBAC 裁决引擎后，控制面更加精简（建议 MSRV `1.88+`）：

| 组件 / Crate | 职责 | 选型说明 |
| :--- | :--- | :--- |
| `axum 0.8` + `tower-http` | REST API、WOPI 路由、MCP 挂载、Trace/限流 | 生态成熟、零额外运行时开销 |
| `tokio` | 异步事件循环、GPU 信号量限流与优雅停机 | 工业标准异步运行时 |
| `sqlx`（PostgreSQL） | 强类型异步 DB 访问与迁移 | 编译期 SQL 校验、支持事务发件箱 |
| `aws-sdk-s3` | 对接 RustFS（标准 S3 API） | 生成 Multipart Presigned URL 与 Range 访问 |
| `rmcp` | 官方 Rust MCP SDK（Streamable HTTP） | 原生 `#[tool]` 宏与 `schemars` 自动导出 Schema |
| `jsonwebtoken` | 验签上层 Capability Token 与 WOPI 令牌 | 强类型校验签名、期限、`allowed_projects` 与 `caps` |
| `redis`（deadpool-redis） | WOPI 30m 写锁、令牌 `jti` 吊销名单与限流 | 单机轻量运行，未来可平滑切集群 |
| `tracing` + `reqwest` | 结构化日志、OpenViking 同步与审计 Webhook | 无需重型观测全家桶即可快速落地 |

### 3.2 数据面：S3 兼容对象存储（RustFS）

> **重要避坑警示**：**MinIO 开源社区版（CE）已归档停更**，其商业版 **AIStor** 带有严格的商用/容量授权约束。本项目**禁用 MinIO CE**。

- **选定方案：RustFS（Apache 2.0，Rust）**——由本项目 `docker-compose.yml` 默认一键拉起单容器，自带 Web 控制台，小文件与大体积音视频延迟极低。
- 业务代码通过 `aws-sdk-s3` 保持标准 S3 协议解耦，未来若需迁移至企业 Ceph RGW 或 SeaweedFS 仅改环境变量即可。

### 3.3 元数据、缓存与异步任务

- **PostgreSQL 16+**：由 `docker-compose.yml` 新建单容器运行并挂载持久化数据卷，仅存 **9 张核心表**（详见 [02-data-model-rbac-audit.md](./02-data-model-rbac-audit.md)）。
- **Redis 7+**：由 `docker-compose.yml` 新建单容器运行，承载 WOPI 30 分钟写锁（强一致兜底于 `wopi_locks` 表）、上层撤权触发的 `jti` 黑名单与限流计数。
- **异步任务（零额外消息队列）**：直接复用 PostgreSQL `outbox_events` + `SELECT ... FOR UPDATE SKIP LOCKED` 驱动 `filebase-worker` 轮询消费。

### 3.4 Office 在线协同编辑（锁定 Collabora Online）

本项目锁定 **Collabora Online（`collabora/code`，MPL 2.0）** 作为唯一在线协同编辑引擎，通过 `crates/filebase-wopi` 实现标准 WOPI 协议：

- **强安全与 DLP**：纯服务端 LibreOffice 核心渲染，向浏览器仅推送瓦片/矢量帧，**原始 Office 文件绝不落地浏览器**；`coolwsd` 自带 chroot + Seccomp-bpf 每文档进程沙箱，支持服务端强制 `DisableExport`、`DisablePrint`、`DisableCopy` 与动态水印。
- **单实例优势**：单机单容器天然保证协同编辑同一份文档的所有用户都在同一个房间内，零粘性路由复杂度。
- **离线中文必备**：容器启动必须挂载开源中文字体包（Noto Sans CJK / 思源宋体 / 文泉驿）至 `/usr/share/fonts/custom/`，防止中文变 `□□□` 方块。

### 3.5 本机 GPU 解析与可选媒体容器

当前单机已配备 **≥16 GB 显存 GPU**，在 `docker-compose.yml` 中默认启用两类解析容器：

- **MinerU（OpenDataLab）**：专攻**重度复杂 PDF**（扫描件 OCR、多栏论文、LaTeX 公式、跨页财报表格），产出 `parsed_markdown`。
- **IBM Docling（MIT）**：通用 PDF / Office 解析及**音视频 Whisper ASR 转写**，产出 `parsed_markdown` 与 `transcript`。
- **显存保护铁律**：Worker 侧内置 **`gpu_semaphore = 1` 串行并发闸门**（可按实际显存调优），防止两个重度 OCR/ASR 任务同时抢占 16 GB 显存触发 OOM；当容器重启或不可用时自动优雅降级标记 `skipped`，不阻塞上传主链路。
- **可选扩展 Profile**：`ffmpeg-runner`（`--profile media`，视频缩略图/关键帧/不兼容格式转码）与 `clamav`（`--profile av`，上传杀毒门禁）。

### 3.6 DSH 集成层（TypeScript / Cordis 插件）

遵循 DeepSeek Harness「一切皆插件」规范，以 `plugins/dsh-plugin-filebase` 交付：

- **Host half（Node）**：读取配置、透传上层签发的 Session Capability Token 并挂载 `/mcp` 客户端。
- **Browser half（`./client`）**：注入左侧「项目资料库」、对话顶栏「挂载项目」、输入框 `@` 文件补全、右侧停靠栏全格式预览 / Collabora 安全 iframe、Agent 产物一键归档按钮。

---

## 4. 推荐 Monorepo 目录规划

```text
filebase/
├── Cargo.toml                         # Rust Workspace 根配置 (MSRV 1.88+)
├── Cargo.lock
├── crates/
│   ├── filebase-core/                 # 领域模型、Trusted/Capability JWT 验签、错误码、审计事件
│   ├── filebase-storage/              # S3 抽象 (aws-sdk-s3)、租户内去重、Presigned URL、Range
│   ├── filebase-wopi/                 # 标准 WOPI 协议路由、锁状态机、Collabora 配置下发
│   ├── filebase-mcp/                  # 官方 rmcp Streamable HTTP Server 工具注册
│   ├── filebase-server/               # axum 主入口：REST API + /wopi + /mcp + /internal/revoke
│   └── filebase-worker/               # Outbox 轮询：OpenViking 同步、GPU 串行解析编排、审计推送
├── migrations/                        # sqlx PostgreSQL 迁移脚本 (0001_init.sql = 9 张核心表)
├── plugins/
│   └── dsh-plugin-filebase/           # DSH Cordis 插件 (Host half + ./client Browser half)
├── adapters/
│   └── rendition-runners/             # MinerU / Docling / FFmpeg Runner 封装模板
├── deploy/
│   ├── docker-compose/                # 单机 Compose（反代 + 6 核心 + 2 GPU + 可选 Profile + 字体挂载）
│   └── offline/                       # 离线镜像打包、加载与定时 pg_dump + rsync 备份还原脚本
├── openapi/                           # 导出的 OpenAPI 3.1 契约
└── docs/                              # 本最终定稿架构设计文档
```
