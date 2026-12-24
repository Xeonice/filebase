# Filebase 项目规划与私有化架构设计（最终定稿）

**Filebase** 是为 **DeepSeek Harness（DSH）** 打造的**单机私有化纯引擎产物与资料存储空间（Artifact & Project File Space）**。它采用类 **Claude Projects** 的项目合集组织形态，支持用户资料上传与 Agent 产出物双向归档、全格式在线预览与 **Collabora Online** 协同编辑、本机 GPU 重度解析派生，当前以**单机 Docker Compose** 一键拉起（架构预留未来平滑扩展多机）。

> **核心定位（对称纯引擎）**：
> - **上层控制面**：唯一身份认证（SSO/OIDC）与 Project 级多租户 RBAC 授权真源。
> - **OpenViking**：整体记忆与 Context 管理（`viking://`、L0/L1/L2、语义检索、Skills/Memories）。
> - **`filebase`**：纯粹的**文件与产物真源（SSOT）**，**不做用户/RBAC 系统、不内置向量数据库、不做 RAG、不做对话记忆**。

---

## 核心设计原则

1. **纯粹产物真源（Pure Artifact SSOT）**：仅负责原始文件、不可变版本、项目目录树、WOPI 在线协同、派生渲染件（`parsed_markdown` / `transcript` / 缩略图 / 转码视频）与轻量只追加审计，杜绝职责蔓延到身份体系或向量检索层。
2. **对称纯引擎鉴权（Trusted + Capability Token）**：与 OpenViking 保持完全一致的边界。内部服务调用走 Trusted 网关头，浏览器直连走上层签发的短效 Project 级 Capability JWT；`filebase` 内部仅保留 `tenant_id` 隔离键并验签执行，不维护用户或角色表。
3. **零中转大文件流（Zero-Proxy Data Path）**：Rust 控制面 API 严禁代理大文件字节流。上传走 S3 Multipart Presigned URL 直传，音视频预览走短效签名 + HTTP Range 分片流播放。
4. **全开源合规与单机务实落地**：全栈采用 Apache 2.0 / MIT / MPL 2.0 协议，明确禁用已归档停更的 MinIO 社区版（CE）；所有核心与本机 GPU 解析容器统一由单机 `docker-compose.yml` 编排拉起。

---

## 文档导航

| 文档 | 核心内容 |
| :--- | :--- |
| [01-architecture.md](./01-architecture.md) | 业务背景、四方职责边界（上层控制面 / DSH / `filebase` / OpenViking）、Rust + RustFS + Collabora + 本机 GPU 选型与 Monorepo 目录规划 |
| [02-data-model-rbac-audit.md](./02-data-model-rbac-audit.md) | 精简 9 张核心 PostgreSQL 表 ER 图与 DDL（可直接作 M0 `0001_init.sql`）、双模式轻量鉴权（Trusted 头 + Capability Token）、7 项原子能力与轻量只追加 `audit_events` |
| [03-integrations.md](./03-integrations.md) | DSH Cordis 插件与 Rust `rmcp` MCP 工具契约、OpenViking 双仓协同与防越权三道防线、Collabora Online 标准 WOPI 状态机与本机 GPU 显存并发限流解析流水线 |
| [04-deployment-ha-roadmap.md](./04-deployment-ha-roadmap.md) | 单机 Docker Compose 部署（1 反代 + 6 核心 + 2 默认 GPU 解析 + 2 可选 Profile）、离线交付、单机隔离与备份还原、M0→M4 路线图（6~9 周）与实施前 3 项环境参数 |
| [architecture-report.html](./architecture-report.html) | 独立浏览器可打开的交互式架构评审报告（支持深浅色切换、章节导航与打印 PDF） |

---

## 已定稿核心架构决策（ADR-001 ~ ADR-006）

| ADR 编号 | 决策主题 | 已锁定方案 | 核心理由 |
| :--- | :--- | :--- | :--- |
| **ADR-001** | 与 OpenViking 的边界 | `filebase` 只做文件与产物存储真源，不内置向量库、RAG 引擎或对话记忆 | 团队已选定 OpenViking 管理记忆与 Context；重度 PDF / 音视频仅在 `filebase` 产干净派生件供预览与推送 OpenViking。 |
| **ADR-002** | 权限与审计边界 | 上层控制面全权管 SSO 与 Project 级 RBAC；`filebase` 做纯引擎（`tenant_id` 隔离 + Trusted 头 + Capability JWT），并保留轻量只追加 `audit_events` 表（支持推送上层汇聚） | 消除双份权限真源与越权同步风险，砍掉 4 张身份/角色表与 OIDC 模块，与 OpenViking 完全对称。 |
| **ADR-003** | 控制面与插件技术栈 | 后端控制面使用 **Rust**（`axum 0.8` + `sqlx` + `aws-sdk-s3` + `rmcp` + `jsonwebtoken`）；DSH 插件与 UI 使用 **TypeScript** | 单静态二进制镜像 ~20 MB、常驻内存 20~60 MB、无 GC 抖动且并发安全；去掉 `openidconnect` 后更轻量。 |
| **ADR-004** | 对象存储选型 | 单机新建 **RustFS**（Apache 2.0，自带控制台）；**禁用已归档停更的 MinIO CE** | 规避 MinIO CE 停更与商用授权约束；标准 S3 抽象保留未来平滑切换其他对象存储的能力。 |
| **ADR-005** | Office 在线协同编辑 | 锁定 **Collabora Online（MPL 2.0）** + 标准 **WOPI** 协议，必挂离线开源中文字体 | 纯服务端瓦片渲染（原文件不落地浏览器）+ chroot/Seccomp 沙箱 + 强水印与禁导出/打印/复制；收敛单引擎减少维护面。 |
| **ADR-006** | 本机 GPU 解析与一致性 | 本机（≥16 GB 显存）默认启用 **MinerU + Docling** 容器并做显存串行限流；通过 **Transactional Outbox** + 即时 403 + 每日对账保障与 OpenViking 一致 | 避免单卡 16 GB 显存并发 OOM，服务不可用时自动降级 `skipped`；删文件/撤权即时拦截，杜绝越权召回。 |

---

> **版本核对说明**：涉及 **DSH** 内部具体 UI Slot 名称与 Client Store API，以及 **OpenViking** 具体的资源删除 REST 端点路径与 `trusted` 网关头配置，均已在 [03-integrations.md](./03-integrations.md) 标注「M1/M2 联调前与实际部署版本核对」。
