# 03. 三大核心集成契约（最终定稿）

本文档定义 `filebase` 与 **DSH（DeepSeek Harness）**、**OpenViking**、以及 **Collabora Online（WOPI）/ 本机 GPU 派生流水线** 之间的接口与协议契约。

---

## 1. DSH（DeepSeek Harness）深度集成

### 1.1 Cordis 插件结构（`plugins/dsh-plugin-filebase`）

遵循 DeepSeek Harness「一切皆插件」规范，插件包同时提供 Node **Host half** 与浏览器 **`./client` half**：

- **`package.json` 关键声明**：`dsh.client`、`dsh.bundle.patch`，`exports` 显式导出 `"."` 与 `"./client"`。
- **Host half（`src/index.ts`）**：读取 `cordis.patch.yml` 中的 `filebaseUrl` 与 `mcpEndpoint`，协助向 MCP 客户端透传上层控制面签发的 **Capability Token**（不代理大文件字节流）。
- **Browser half（`src/client/`）**：
  - 左侧导航（`sidebar.panellist`）：挂载「项目资料库」管理页（目录树、拖拽直传、版本历史、派生件状态、OpenViking 同步状态）。
  - 对话顶栏：提供「挂载项目（Mount Projects）」选择器（类 Claude Projects），切换时向上层控制面申请当前会话对应的 Capability Token。
  - 输入框 `@` 引用补全：检索已挂载项目内的文件或指定派生件（如 `@filebase://<project_id>/<artifact_id>#parsed_markdown`）。
  - 右侧停靠栏（`ctx.sidebarRightTabs.register` + `sidebar.right.pane.tab`）：内联预览全格式文件或嵌入 **Collabora Online** 安全 iframe。
  - Agent 消息操作：支持一键「归档为项目交付物」（携带 `dsh_session_id`、`agent_run_id`、`prompt_ref`，标记 `origin = agent_output`）。

> **版本核对提示**：DSH 内部 Slot 名称（`sidebar.panellist`、`sidebar.right.pane.tab`）、`ctx.sidebarRightTabs` 签名及 Client Store API，在 M1 编码前须与团队实际部署的 `@deepseek-ai/dsh-*` 版本核对源码。

### 1.2 `cordis.patch.yml` 声明式挂载示例

```yaml
# $DSH_HOME/profiles/web/cordis.patch.yml
- insert:
    - id: filebase
      name: "@org/dsh-plugin-filebase"
      config:
        baseUrl: https://filebase.internal.company.com
        mcpEndpoint: https://filebase.internal.company.com/mcp
        tokenProvider: control-plane-session
        features:
          projectMountBar: true
          atMention: true
          archiveAgentOutput: true
          collaborativeEdit: true

- id: mcp-filebase
  name: "@deepseek-ai/dsh-mcp-client"
  config:
    transport: streamable-http
    url: https://filebase.internal.company.com/mcp
    headers:
      Authorization: !!js "Bearer " + process.env.DSH_SESSION_FILEBASE_TOKEN
    timeoutMs: 30000
```

### 1.3 Rust `rmcp` Streamable HTTP MCP 工具契约（`/mcp`）

每次工具调用从 HTTP `Authorization` 头解析 **Capability Token**，严格校验 `tenant_id`、`allowed_projects`、`caps` 与 Redis `jti` 黑名单，并写入 `audit_events`（`actor_type = 'agent'`）。

| MCP 工具名 | 所需 `cap` | 输入 / 返回概要 | 审计动作 |
| :--- | :--- | :--- | :--- |
| `filebase_project_list` | `read` | 列出 `allowed_projects` 内的项目、文件数与 OpenViking 同步配置 | `dsh.project_listed` |
| `filebase_artifact_list` | `read` | 按 `project_id`、`folder_id`、`category`、`origin` 分页列出文件与派生件 | `artifact.listed` |
| `filebase_artifact_metadata` | `read` | 返回元信息、DLP 策略、可用派生件清单与 OpenViking URI | `artifact.read` |
| `filebase_artifact_read_text` | `read` | 支持 `prefer_rendition`（`parsed_markdown`/`transcript`）与字节分片（默认 ≤64 KiB） | `dsh.artifact_referenced` |
| `filebase_artifact_download_url` | `download` | 返回 ≤300s Presigned URL；`dlp.allow_download=false` 硬阻断 | `artifact.downloaded` / `access.denied` |
| `filebase_artifact_save_output` | `agent_write` | 新建或追加不可变版本，强制记录 `dsh_session_id` / `agent_run_id` / `prompt_ref` | `agent.output_archived` |
| `filebase_artifact_request_rendition` | `read` | 异步入队触发 `parsed_markdown` / `transcript` / `pdf_preview`，不阻塞对话 | `rendition.requested` |

**`rmcp` 生产要点**：
1. **显式配置 `allowed_hosts`**：挂在单机反向代理（Caddy/Nginx）及内网域名后时，必须将合法域名加入 `allowed_hosts`，防止 loopback DNS Rebinding 防护拦截正常请求。
2. **默认无状态（Stateless Streamable HTTP）**：工具调用全部基于数据库与 Capability JWT，单机重启或未来扩容多副本都不丢会话。
3. **硬限制单次文本返回上限**：默认 `64 KiB`（可配上限 `256 KiB`），长文档与音视频引导 Agent 优先读派生件或交由 OpenViking L0/L1/L2 检索。

---

## 2. 与 OpenViking 的双仓协同契约

### 2.1 命名空间与身份映射

| `filebase` 字段 | OpenViking 映射 | 说明 |
| :--- | :--- | :--- |
| `tenant_id` | HTTP 头 `X-OpenViking-Account` | 外层租户隔离边界 |
| `actor_id`（上层传入） | HTTP 头 `X-OpenViking-User` | 内层用户/操作者边界 |
| `artifacts.id` | `viking://resources/projects/<project_id>/<artifact_id>/` | 写入 `artifacts.openviking_uri` |
| 服务身份密钥 | HTTP 头 `X-API-Key`（`trusted` 模式） | 仅允许 `filebase-worker` 内网调用 |

> **关键设计**：当文件存在就绪的 `parsed_markdown` 或 `transcript` 派生件（重度扫描 PDF、财报表格、音视频）时，优先将**干净的派生文本**推给 OpenViking，避免重复 OCR/ASR 或直接吞下大视频二进制。

### 2.2 时序流 1：上传 / 本机 GPU 解析 → 单向同步 OpenViking

```mermaid
sequenceDiagram
    autonumber
    participant Web as "DSH Web UI"
    participant API as "filebase-server (Rust)"
    participant S3 as "RustFS (S3)"
    participant PG as "PostgreSQL (Outbox)"
    participant Wk as "filebase-worker"
    participant GPU as "MinerU / Docling (GPU 串行)"
    participant OV as "OpenViking Server"

    Web->>API: 携带 Capability JWT 请求上传凭证
    API->>PG: 验签 + 租户内 sha256 去重检查
    API-->>Web: 返回短效 Presigned PUT URL
    Web->>S3: 直传原始文件 (零中转)
    Web->>API: upload_complete 回调
    API->>PG: 事务写 artifacts + versions + outbox_events + audit_events
    Wk->>PG: 轮询 pending 事件 (SKIP LOCKED)
    opt 重度 PDF / 音视频需要派生
        Wk->>GPU: 获取 gpu_semaphore=1 后调用解析
        GPU-->>Wk: 返回 parsed.md 或 transcript.md
        Wk->>S3: 写入派生件 Blob
        Wk->>PG: 更新 artifact_renditions=ready
    end
    opt sync_to_openviking=true
        Wk->>OV: "POST /api/v1/resources (trusted headers)"
        OV-->>Wk: 返回入库受理状态
        Wk->>PG: 更新 openviking_status=synced + 写审计
    end
```

### 2.3 时序流 2：撤权 / 删除 → 三道防越权闭环

```mermaid
sequenceDiagram
    autonumber
    participant CP as "上层控制面"
    participant API as "filebase-server (Rust)"
    participant RedisPG as "Redis + PG (Outbox)"
    participant DSH as "旧 DSH 会话 / MCP"
    participant Wk as "filebase-worker"
    participant OV as "OpenViking Server"

    CP->>API: 撤权吊销令牌 (/internal/tokens/revoke) 或软删文件
    API->>RedisPG: 写入 jti 黑名单 / deleted_at + Outbox + 审计
    DSH->>API: 携带旧 Capability Token 尝试读取
    API-->>DSH: 防线1 (即时): 立即返回 401/403
    Wk->>RedisPG: 消费 artifact.deleted / project.revoked 事件
    Wk->>OV: 调用删除接口清理 viking://resources/projects/...
    Wk->>RedisPG: 更新状态或指数退避重试 (超限进 dead_letter 告警)
    Note over Wk,OV: 防线3: 每日 Reconciliation 对账清理孤儿索引
```

> **版本核对提示**：OpenViking 的 `POST /api/v1/resources` 与 `X-OpenViking-Account` / `X-OpenViking-User` / `trusted` 模式约定已明确；**具体删除资源 REST 路由（对应 `FSService.rm()`）与上传临时 ID 接口**须在 M2 联调前与团队部署的 OpenViking 版本核对。

---

## 3. Collabora Online（WOPI）与本机 GPU 派生流水线

### 3.1 标准 WOPI 端点规范（`crates/filebase-wopi`）

本项目锁定 **Collabora Online（`collabora/code`，MPL 2.0）** 作为唯一协同编辑引擎，端点挂载于 `/wopi/files/{artifact_id}`，通过短效 WOPI JWT（由 Capability Token 派生或上层直接签发）鉴权：

| HTTP 方法 & 路径 | `X-WOPI-Override` | 核心行为 |
| :--- | :--- | :--- |
| `GET /wopi/files/{id}` | — | **`CheckFileInfo`**：返回文件名、大小、版本、SHA-256、操作者姓名、`UserCanWrite` 及 DLP 策略（`DisableExport` / `DisablePrint` / `DisableCopy` / `WatermarkText`） |
| `GET /wopi/files/{id}/contents` | — | **`GetFile`**：仅供隔离网桥内的 Collabora 容器拉取原文件字节流，绝不返回给浏览器 |
| `POST /wopi/files/{id}` | `LOCK` | **`Lock`**：Redis 30m 热锁 + `wopi_locks` 持久化；冲突返回 `409 Conflict` 并回传当前 `X-WOPI-Lock` |
| `POST /wopi/files/{id}` | `GET_LOCK` | **`GetLock`**：返回当前锁 ID |
| `POST /wopi/files/{id}` | `REFRESH_LOCK` | **`RefreshLock`**：校验锁 ID 匹配后续期 30 分钟 |
| `POST /wopi/files/{id}` | `UNLOCK` | **`Unlock`**：校验锁 ID 匹配后释放锁 |
| `POST /wopi/files/{id}` | `LOCK` + `X-WOPI-OldLock` | **`UnlockAndRelock`**：原子替换锁 ID |
| `POST /wopi/files/{id}/contents` | `PUT` | **`PutFile`**：上传新对象至 RustFS、原子生成新不可变版本（`source_kind='wopi_save'`）、写 `audit_events` 与 Outbox 重同步 |
| `POST /wopi/files/{id}` | `PUT_RELATIVE` | **`PutRelativeFile`**：支持「另存为」生成新 Artifact |

### 3.2 WOPI 锁与版本状态机

```mermaid
stateDiagram-v2
    [*] --> Unlocked: 初始状态
    Unlocked --> Locked: "LOCK (Redis TTL 30m + wopi_locks)"
    Locked --> Locked: "REFRESH_LOCK / UnlockAndRelock"
    Locked --> Saving: "PUT (锁 ID 匹配且有 wopi_write)"
    Saving --> Locked: "S3 写入 + 新增版本 + 审计/Outbox"
    Saving --> Conflict: "锁冲突或失效 (409 Conflict)"
    Locked --> Unlocked: "UNLOCK 或 TTL 30m 到期"
    Conflict --> Locked: "客户端重新拉取版本与加锁"
```

**Collabora 安全与离线中文要点**：
- 放在 Docker `internal: true` 隔离网桥内，禁止访问外网、PostgreSQL 或 RustFS 管理端口，仅允许访问 `filebase-server` 的 `/wopi/*`；
- 启用 `coolwsd` 默认 chroot + Seccomp-bpf 沙箱；
- 必挂开源中文字体包（Noto Sans CJK / 思源宋体 / 文泉驿）至 `/usr/share/fonts/custom/`。

### 3.3 全格式预览与派生件矩阵

| 文件类型 | 在线预览方式 | 传输方式 | 派生件 / 引擎 | DLP 控制 |
| :--- | :--- | :--- | :--- | :--- |
| Markdown / 代码 / TXT / JSON | Shiki / CodeMirror 原生渲染 | 短效 API / Range | 直接复用原文件 | 禁导出按钮、水印 |
| 普通 PDF | PDF.js 内联渲染 | Presigned + Range | 可选 `parsed_markdown` | 水印 / 禁下载打印 |
| **重度复杂 PDF**（扫描/公式/表格） | PDF.js 原件 + **双栏切 MD** | Range 原件 + 派生流 | **本机 GPU MinerU / Docling** → `parsed_markdown` | 派生件继承原件 DLP |
| Word / PPT / Excel / ODT | **Collabora Online** iframe | WOPI 服务端直连 | 可选 `pdf_preview` | 服务端禁导出/打印/复制 + 水印 |
| 图片（PNG/JPG/WebP/SVG） | 安全渲染（SVG 净化防 XSS） | Presigned URL | 可选 `ffmpeg-runner` → `thumbnail` | 禁下载叠加水印/Canvas |
| 音频（MP3/WAV/M4A） | HTML5 Audio + 字幕联动 | **HTTP Range 分片流** | **本机 GPU Docling (Whisper)** → `transcript` | 短效签名 + 播放审计 |
| 视频（MP4/MOV/MKV/WEBM） | HTML5 Video + 关键帧/字幕 | **HTTP Range 分片流** | `ffmpeg` → `transcoded_mp4`；**Docling** → `transcript` | 短效签名 + 动态水印 |

### 3.4 本机 ≥16 GB GPU 显存并发限流（`RenditionRunner`）

`filebase-worker` 通过统一 HTTP 契约调用本机 GPU 解析容器（同样保持零中转大文件流）：

```text
POST {runner_base_url}/v1/jobs
{
  "job_id": "<uuid>",
  "kind": "parsed_markdown" | "transcript" | "transcoded_mp4" | "thumbnail",
  "input_url": "<短效 RustFS Presigned GET URL>",
  "output_upload_url": "<短效 RustFS Presigned PUT URL>",
  "mime_type": "application/pdf",
  "options": { "ocr_lang": "ch,en", "extract_tables": true, "extract_formulas": true }
}
```

- **单卡显存防 OOM 策略**：`filebase-worker` 内置全局 **`gpu_semaphore = 1`**（可通过环境变量 `GPU_MAX_CONCURRENCY` 调整），确保 MinerU（扫描 OCR/版面模型）与 Docling（Whisper ASR）**串行排队执行**，绝不在 16 GB 单卡上同时爆显存。
- **优雅降级**：若解析容器临时重启或超时故障，重试后将任务标记为 `skipped` / `failed` 并记录元数据，绝不影响正常上传、存储、预览与 Collabora 协同编辑。
