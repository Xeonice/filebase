# 04. 单机部署、离线备份与研发路线图（最终定稿）

> **最终部署形态**：**单机 Docker Compose 私有化一键拉起**（宿主机配备 ≥16 GB 显存 GPU），不引入 Kubernetes、独立消息中间件或跨机集群复杂度。

---

## 1. 单机部署架构（1 反代 + 6 核心 + 2 默认 GPU 解析）

### 1.1 容器清单

| 分类 | 容器名 | 镜像 / 构建源 | 作用（大白话） | 参考内存 / 显存 |
| :--- | :--- | :--- | :--- | :--- |
| **入口代理** | `caddy`（或 `nginx`） | `caddy:2-alpine` | 唯一 HTTPS 443 入口，按路径转发 API / MCP / WOPI / Collabora / S3 | 64 MB |
| **核心 1** | `filebase-server` | Rust 静态二进制 | 前台接待：验签 Capability JWT、管目录、发直传凭证、暴露 `/wopi` 和 `/mcp` | 128 MB |
| **核心 2** | `filebase-worker` | Rust 静态二进制 | 后台工人：轮询 PG Outbox、串行调度 GPU 解析、同步 OpenViking 与审计回调 | 128 MB |
| **核心 3** | `postgres` | `postgres:16-alpine` | 记账本：新建容器存 9 张核心表与月分区 `audit_events` | 1~2 GB |
| **核心 4** | `redis` | `redis:7-alpine` | 临时小黑板：新建容器存 WOPI 写锁与 `jti` 吊销黑名单 | 256 MB |
| **核心 5** | `rustfs` | `rustfs/rustfs` | 文件仓库：Apache 2.0 对象存储 + 控制台（**禁用已归档 MinIO CE**） | 1 GB |
| **核心 6** | `collabora` | `collabora/code` | 在线办公：单实例多人协同编辑（MPL 2.0，**必挂中文字体**） | 2~4 GB |
| **GPU 1** | `mineru-runner` | MinerU 封装镜像 | 重度扫描件 PDF OCR、论文公式与跨页表格 → `parsed_markdown` | 串行占用 GPU |
| **GPU 2** | `docling-runner` | Docling 封装镜像 | 通用 Office/PDF 解析与音视频 Whisper ASR → `transcript` | 串行占用 GPU |
| *选配 `--profile media`* | `ffmpeg-runner` | 轻量 FFmpeg 镜像 | 图片/视频缩略图、关键帧与不兼容视频格式转码 | 1 GB |
| *选配 `--profile av`* | `clamav` | `clamav/clamav` | 上传文件病毒扫描（安全合规要求时开启） | 2 GB |

> **GPU 显存防 OOM 提示**：本机采用单张 ≥16 GB GPU 时，Worker 侧通过 `gpu_semaphore = 1` 让 `mineru-runner` 与 `docling-runner` 串行排队，并按需设置模型按闲置释放显存，确保稳定不崩溃。

### 1.2 单机部署拓扑图

```mermaid
flowchart TB
    CP["上层控制面 (SSO / RBAC 真源)"]
    User["内网浏览器 / DSH"] --> Proxy["Caddy / Nginx (唯一 443 HTTPS 入口)"]
    CP -->|"Trusted 内网接口 / 吊销令牌"| API

    subgraph Host["单台 Linux GPU 服务器 (Docker Compose)"]
        direction TB
        subgraph Core["核心 6 容器 (默认必启 · 私有网桥)"]
            API["filebase-server (Rust)"]
            WK["filebase-worker (Rust)"]
            PG["PostgreSQL 16 (9 表 + 持久化卷)"]
            RD["Redis 7 (热锁 / jti 吊销)"]
            S3["RustFS S3 (持久化卷)"]
            Collab["Collabora Online (隔离网桥 + 中文字体)"]
        end

        subgraph GPUSet["默认启用本机 GPU 解析 (NVIDIA Runtime · 串行限流)"]
            MinerU["mineru-runner (OCR/公式/表格)"]
            Docling["docling-runner (Office/Whisper ASR)"]
        end

        subgraph Opt["按需选配 Profiles (默认关)"]
            Media["ffmpeg-runner (转码/缩略图)"]
            AV["ClamAV (病毒扫描)"]
        end
    end

    Backup["外挂盘 / NAS (定时 pg_dump + rsync)"]
    OV["既有 OpenViking 服务"]

    Proxy -->|"/api /mcp /wopi"| API
    Proxy -->|"/cool /hosting"| Collab
    Proxy -->|"/s3 (Presigned 直传)"| S3
    API --> PG
    API --> RD
    API --> S3
    Collab <-->|"内网 /wopi/*"| API
    WK --> PG
    WK --> S3
    WK --> MinerU
    WK --> Docling
    WK -.-> Media
    WK -.-> AV
    WK -->|"trusted HTTP (内网)"| OV
    PG -.-> Backup
    S3 -.-> Backup
```

### 1.3 推荐宿主机配置

- **CPU / 内存**：8 核+ CPU / 32 GB 内存（需同时承载 Core 6 容器与 MinerU/Docling 推理进程）。
- **GPU**：已确认 ≥16 GB 显存 NVIDIA 显卡（宿主机安装驱动 + **NVIDIA Container Toolkit**）。
- **磁盘**：建议 ≥500 GB SSD（系统与模型权重约 50~80 GB，其余按项目文件总量与备份策略扩展）。

---

## 2. 离线交付、单机隔离与备份还原

### 2.1 内网全离线交付 4+1 件套

1. **编排与脚本**：`docker-compose.yml`、`.env` 模板、一键启停与备份/还原脚本。
2. **离线镜像包**：`docker save` 打包全部镜像（Rust 静态镜像 ~20 MB），内网 `docker load` 导入。
3. **Collabora 离线中文字体包（必选）**：开源字体（Noto Sans CJK / 思源宋体 / 文泉驿）挂载至 `/usr/share/fonts/custom/`，防止中文 Word/PPT 变 `□□□` 方块。
4. **DSH 插件离线包**：`plugins/dsh-plugin-filebase` 构建为 `.tgz` 归档离线安装。
5. **GPU 离线模型权重目录（+1）**：提前下载 MinerU OCR/版面/公式权重与 Docling Whisper ASR 权重挂载为只读目录，运行时禁止外网拉取 HuggingFace。

### 2.2 单机安全隔离要点

- **唯一对外端口**：宿主机只开放 **443（HTTPS）**；PG、Redis、RustFS 管理台、Collabora 内部端口全部留在 Docker 私有网桥内，不直接对外暴露。
- **剥离伪造头**：反向代理必须丢弃外部请求自带的 `X-Service-Key`、`X-Tenant-Id`、`X-Actor-Id` 头，防止 Trusted 模式被绕过。
- **Collabora 禁外网隔离**：放入 `internal: true` 独立网桥，仅允许访问 `filebase-server` 的 `/wopi/*`，禁止访问外网、PG 或 RustFS 管理端。
- **OpenViking `trusted` 保护**：仅允许 `filebase-worker` 内网访问 OpenViking `trusted` 端口，绝不暴露给浏览器。

### 2.3 单机定时备份与日常巡检

| 备份对象 | 建议方式 | 频率 | 恢复方式 |
| :--- | :--- | :--- | :--- |
| **PostgreSQL 数据** | 定时 `docker compose exec -T postgres pg_dump -Fc`（保留 14 天） | 每日 1 次 | `pg_restore` 分钟级恢复 |
| **RustFS 文件卷** | `rsync` / `rclone sync` 增量同步至外挂盘 / NAS | 每日 1 次 | 同步回数据卷重启容器 |
| **审计月度归档** | 按月导出 `audit_events` 旧分区压缩存档并记录 SHA-256 | 每月 1 次 | 合规审查按需导入查阅 |

**日常巡检 4 件事**：① 磁盘使用率（>80% 扩容）；② `docker compose ps` 与 `nvidia-smi` 状态；③ `outbox_events` 中 `dead_letter > 0` 立即排查（同步 OpenViking 异常）；④ 每日备份脚本成功记录。

> **演进预留**：控制面完全无状态、数据走标准 S3 与 PostgreSQL，未来若需多机 HA，只需替换部署编排与外部存储地址，业务代码零重写。

---

## 3. 精简研发路线图（M0 → M4，约 6~9 周）

砍掉自建 OIDC/RBAC/成员 UI、ONLYOFFICE 适配与多机 K8s HA 后，2~3 名工程师并行总周期大幅缩短为 **6~9 周**：

| 阶段 | 预估周期 | 核心目标 | 主要交付物 |
| :--- | :---: | :--- | :--- |
| **M0：脚手架与单机栈** | 1 周 | 跑通工程骨架与 Compose | Cargo/pnpm Monorepo、`0001_init.sql`（9 表）、`docker-compose.yml`（反代 + 6 核心 + 2 GPU 占位）、CI 检查 |
| **M1：纯引擎核心 + DSH MVP** | 2 周 | 闭环类 Claude Projects | 项目/目录/文件/版本 API、RustFS 直传、Trusted/Capability JWT 验签、轻量 `audit_events`、`rmcp` 工具与 DSH 基础 UI |
| **M2：Collabora WOPI + OpenViking 闭环** | 2 周 | 在线编辑与防越权同步 | `filebase-wopi` 端点与锁、Collabora（中文字体 + 水印 DLP）、`jti` 吊销、Outbox → OpenViking 清理与每日对账 |
| **M3：本机 GPU 解析与音视频** | 1~2 周 | 跑通扫描 PDF 与字幕转写 | `RenditionRunner` + `gpu_semaphore=1` 串行限流、MinerU/Docling 联调、DSH 双栏 MD 预览与音视频 Range 字幕联动 |
| **M4：单机加固、离线包与备份演练** | 1~2 周 | 达到单机生产交付标准 | 离线 `docker load` 包（含字体与模型权重）、网桥隔离、定时备份与一键还原脚本、基础压测与重启恢复演练 |

### 各阶段验收标准（Acceptance Criteria）

- **M0**：`docker compose up -d` 拉起核心容器，`cargo check` / `pnpm build` 绿灯，`0001_init.sql` 空库幂等迁移成功。
- **M1**：100 MB 直传时 `filebase-server` 内存增长 < 10 MB；伪造/越界 Capability JWT 全部 `401/403` 并写入 `audit_events`；DSH 挂载、`@` 引用与归档产物跑通。
- **M2**：双用户编辑同一 `.docx` 锁互斥与版本记录正常；禁下载下抓包确认无原 Office 字节落地；上层调撤权接口后 < 1 秒拦截，OpenViking < 60 秒清理且对账 0 残留。
- **M3**：同时提交扫描 PDF 与音视频任务，验证串行排队不爆 16 GB 显存且均产出正确派生件；关闭 GPU 容器后优雅降级为 `skipped`。
- **M4**：全断网环境完成 `docker load` 拉起且中文文档无乱码；完成一次「清空数据 → 从备份还原 → 校验 SHA-256」完整演练。

---

## 4. 风险登记表与 M0 启动前环境参数

### 4.1 主要风险与缓解措施

| 风险项 | 等级 | 缓解措施 |
| :--- | :---: | :--- |
| **OpenViking 删除接口 / `trusted` 头语义差异** | 高 | 抽象 `OpenVikingClient` trait，M2 前以实测实例完成契约测试 |
| **单卡 16 GB GPU 显存争抢 OOM** | 高 | Worker 内置 `gpu_semaphore = 1` 串行队列 + 闲置释放显存，故障自动降级 `skipped` |
| **MinIO CE 停更供应链与授权风险** | 高 | 基线直接禁用，采用 Apache 2.0 的 **RustFS** |
| **单机硬盘故障或误删数据** | 高 | 定时 `pg_dump` + RustFS 卷异机/NAS 备份，上线前演练还原 |
| **Prompt Injection 诱导跨项目越权** | 高 | 强制 Capability JWT 绑定 `allowed_projects` 与 `dlp.allow_download` |
| **DSH 内部 UI Slot / Store API 版本变动** | 中 | 薄适配层隔离，M0/M1 前锁定实际部署版本 |
| **Collabora 中文字体缺失变方块乱码** | 中 | 交付包强制内置开源 CJK 字体挂载至容器 |

### 4.2 已锁定决策 & 启动 M0 前仅需补充的 3 个环境参数

**已全部锁定（无需再决策）**：
- [x] 上层控制面全权管多租户 RBAC，`filebase` 做纯引擎（`tenant_id` 隔离 + Trusted + Capability JWT）
- [x] `filebase` 保留轻量只追加 `audit_events` 表 + 支持推给上层控制面
- [x] 锁定 **Collabora Online（MPL 2.0）** 作为唯一在线协同编辑引擎
- [x] 本机已有 **≥16 GB GPU**，默认启用 **MinerU + Docling**（串行限流）
- [x] 全部基础容器（PG 16 + Redis 7 + RustFS + Collabora）由 `docker-compose.yml` 一键拉起
- [x] 当前只做单机私有化部署，禁用 MinIO CE，不引入 K8s / NATS / 向量库

**开工前补充 3 个具体参数即可**：
- [ ] **DSH 与 OpenViking 目标版本号 / 仓库分支**（用于 M1/M2 接口契约核对）
- [ ] **定时备份存放路径**（外挂盘、公司 NAS 路径还是内网另一台机器）
- [ ] **默认业务阈值**（单文件最大上传如 2 GB / 10 GB、软删保留期如 30 天、审计留存年限）
