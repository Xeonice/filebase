# 02. 精简数据模型、轻量鉴权与只追加审计（最终定稿）

因为**上层控制面已是唯一身份认证（SSO/OIDC）与 Project 级多租户 RBAC 真源**，`filebase` 不再维护 `tenants`、`users`、`project_members`、`artifact_acls` 四张表，数据模型收敛为极度干净的 **9 张核心表**（可直接作为 M0 `migrations/0001_init.sql` 的蓝本）。

---

## 1. 领域实体关系（9 张核心表）

所有业务表均携带 `tenant_id TEXT NOT NULL` 作为隔离分区键，并记录上层传入的 `actor_id` 字符串（不建外键）。

```mermaid
erDiagram
    PROJECTS ||--o{ FOLDERS : "organizes"
    FOLDERS ||--o{ FOLDERS : "parent_child"
    PROJECTS ||--o{ ARTIFACTS : "stores"
    FOLDERS ||--o{ ARTIFACTS : "contains"
    ARTIFACTS ||--o{ ARTIFACT_VERSIONS : "versions"
    STORAGE_BLOBS ||--o{ ARTIFACT_VERSIONS : "backs"
    ARTIFACT_VERSIONS ||--o{ ARTIFACT_RENDITIONS : "derives"
    STORAGE_BLOBS ||--o{ ARTIFACT_RENDITIONS : "backs_rendition"
    ARTIFACTS ||--o| WOPI_LOCKS : "locks"

    PROJECTS {
        uuid id PK
        text tenant_id
        text name
        boolean sync_to_openviking_default
        jsonb dlp_defaults
    }
    FOLDERS {
        uuid id PK
        text tenant_id
        uuid project_id FK
        uuid parent_id FK
        text name
        text path_ltree
    }
    STORAGE_BLOBS {
        uuid id PK
        text tenant_id
        char_64 sha256
        bigint size_bytes
        text s3_key
        text av_scan_status
    }
    ARTIFACTS {
        uuid id PK
        text tenant_id
        uuid project_id FK
        uuid folder_id FK
        text origin
        text category
        uuid current_version_id
        text dsh_session_id
        boolean sync_to_openviking
        timestamptz deleted_at
    }
    ARTIFACT_VERSIONS {
        uuid id PK
        text tenant_id
        uuid artifact_id FK
        int version_no
        uuid blob_id FK
        text source_kind
    }
    ARTIFACT_RENDITIONS {
        uuid id PK
        text tenant_id
        uuid version_id FK
        text kind
        text status
        text parser_engine
        uuid blob_id FK
    }
    WOPI_LOCKS {
        uuid artifact_id PK
        text tenant_id
        text lock_id
        text holder_actor_id
        timestamptz expires_at
    }
    OUTBOX_EVENTS {
        uuid id PK
        text tenant_id
        text event_type
        jsonb payload
        text status
    }
    AUDIT_EVENTS {
        uuid id PK
        text tenant_id
        timestamptz occurred_at
        text actor_id
        text action
        text outcome
    }
```

---

## 2. 核心 PostgreSQL DDL（`0001_init.sql` 蓝本）

> **安全铁律**：`storage_blobs` 严格按 `(tenant_id, sha256)` 做**租户内去重**，**严禁跨租户物理去重**，杜绝通过秒传探测他租户文件，也满足按租户独立销毁的要求。

```sql
-- 1. 项目/合集表（类 Claude Projects 逻辑容器，ID 可由上层传入或本引擎生成）
CREATE TABLE projects (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   TEXT NOT NULL,
    name                        TEXT NOT NULL,
    description                 TEXT NOT NULL DEFAULT '',
    sync_to_openviking_default  BOOLEAN NOT NULL DEFAULT false,
    dlp_defaults                JSONB NOT NULL DEFAULT '{"allow_download": true, "allow_print": false, "allow_copy": false, "watermark": true}'::jsonb,
    created_by                  TEXT NOT NULL, -- 上层控制面传入的 actor_id
    archived_at                 TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_projects_tenant ON projects(tenant_id) WHERE archived_at IS NULL;

-- 2. 文件夹表（项目内多级目录树）
CREATE TABLE folders (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   TEXT NOT NULL,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    parent_id   UUID REFERENCES folders(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    path_ltree  TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    deleted_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX uq_folder_sibling ON folders(project_id, COALESCE(parent_id, '00000000-0000-0000-0000-000000000000'::uuid), name)
    WHERE deleted_at IS NULL;

-- 3. 物理对象表（严格租户内 SHA-256 去重 + 引用计数 + 病毒扫描状态）
CREATE TABLE storage_blobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    sha256          CHAR(64) NOT NULL,
    size_bytes      BIGINT NOT NULL CHECK (size_bytes >= 0),
    mime_type       TEXT NOT NULL,
    s3_bucket       TEXT NOT NULL,
    s3_key          TEXT NOT NULL, -- t/{tenant_id}/blobs/{sha[0..2]}/{sha}
    ref_count       INT NOT NULL DEFAULT 0 CHECK (ref_count >= 0),
    av_scan_status  TEXT NOT NULL DEFAULT 'skipped' CHECK (av_scan_status IN ('pending', 'clean', 'infected', 'skipped')),
    av_scanned_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, sha256)
);

-- 4. 资料/产物主表（显式区分用户资料与 Agent 产出物）
CREATE TABLE artifacts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           TEXT NOT NULL,
    project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    folder_id           UUID REFERENCES folders(id) ON DELETE SET NULL,
    name                TEXT NOT NULL,
    origin              TEXT NOT NULL CHECK (origin IN ('user_upload', 'agent_output', 'imported')),
    category            TEXT NOT NULL CHECK (category IN ('source', 'deliverable')),
    current_version_id  UUID, -- 指向 artifact_versions.id（应用层或延迟外键维护）
    tags                TEXT[] NOT NULL DEFAULT '{}',
    -- DSH 产物溯源元数据（origin='agent_output' 时必填）
    dsh_session_id      TEXT,
    agent_run_id        TEXT,
    prompt_ref          TEXT,
    -- OpenViking 协同状态
    sync_to_openviking  BOOLEAN NOT NULL DEFAULT false,
    openviking_uri      TEXT, -- viking://resources/projects/{project_id}/{artifact_id}
    openviking_status   TEXT NOT NULL DEFAULT 'disabled' CHECK (openviking_status IN ('disabled', 'pending', 'synced', 'failed', 'deleted')),
    dlp_policy          JSONB, -- 非 NULL 时覆盖 project.dlp_defaults
    created_by          TEXT NOT NULL,
    deleted_at          TIMESTAMPTZ,
    purge_after         TIMESTAMPTZ, -- 软删保留期到期后允许物理 GC 清理
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_artifacts_project_active ON artifacts(tenant_id, project_id, folder_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_artifacts_session ON artifacts(tenant_id, dsh_session_id) WHERE dsh_session_id IS NOT NULL;

-- 5. 不可变版本表
CREATE TABLE artifact_versions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    artifact_id     UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    version_no      INT NOT NULL CHECK (version_no > 0),
    blob_id         UUID NOT NULL REFERENCES storage_blobs(id),
    size_bytes      BIGINT NOT NULL,
    mime_type       TEXT NOT NULL,
    sha256          CHAR(64) NOT NULL,
    source_kind     TEXT NOT NULL CHECK (source_kind IN ('upload', 'wopi_save', 'agent_write', 'restore')),
    comment         TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (artifact_id, version_no)
);

-- 6. 派生件表（仅存渲染/转写/解析结果，严禁存向量）
CREATE TABLE artifact_renditions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    artifact_id     UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    version_id      UUID NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('thumbnail', 'pdf_preview', 'parsed_markdown', 'transcript', 'transcoded_mp4', 'keyframes')),
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'ready', 'failed', 'skipped')),
    parser_engine   TEXT NOT NULL, -- mineru / docling / ffmpeg / builtin
    parser_version  TEXT,
    blob_id         UUID REFERENCES storage_blobs(id),
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (version_id, kind, parser_engine)
);

-- 7. WOPI 写锁持久化兜底表（配合 Redis 30m 热锁）
CREATE TABLE wopi_locks (
    artifact_id     UUID PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
    tenant_id       TEXT NOT NULL,
    lock_id         TEXT NOT NULL,
    holder_actor_id TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 8. 事务发件箱表（驱动 OpenViking 同步、GPU 解析调度与上层审计回调）
CREATE TABLE outbox_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    event_type      TEXT NOT NULL, -- artifact.created / artifact.version_saved / artifact.deleted / project.revoked / rendition.ready / audit.forward
    aggregate_id    UUID NOT NULL,
    payload         JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'done', 'dead_letter')),
    retry_count     INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at    TIMESTAMPTZ
);
CREATE INDEX idx_outbox_pending ON outbox_events(status, next_retry_at) WHERE status IN ('pending', 'processing');

-- 9. 轻量只追加审计事件表（按月分区，应用账号仅授 INSERT/SELECT）
CREATE TABLE audit_events (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_id        TEXT,
    actor_type      TEXT NOT NULL CHECK (actor_type IN ('user', 'agent', 'service', 'system')),
    dsh_session_id  TEXT,
    agent_run_id    TEXT,
    request_id      TEXT NOT NULL,
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    artifact_sha256 CHAR(64),
    version_no      INT,
    outcome         TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    forwarded_at    TIMESTAMPTZ, -- 可选：异步推送至上层控制面统一审计中心的游标
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);
```

---

## 3. 双模式轻量鉴权（Trusted + Capability Token）

`filebase` 不关心「某个用户属于什么角色或部门」，只执行上层控制面已经裁决好的授权结果。

### 模式 A：服务间内网调用（Trusted 模式，与 OpenViking 对称）

适用于 **上层控制面后端 → `filebase-server`**（如创建/归档项目、代为删文件、触发吊销 `jti`、同步审计游标）：

```http
X-Service-Key: <内网预共享密钥，仅限私有网桥>
X-Tenant-Id: t_acme
X-Actor-Id: u_zhangsan
X-Session-Id: sess_optional
```

- 仅当 `X-Service-Key` 校验通过时采信透传头；对外反向代理路径**一律剥离**外部客户端伪造的 `X-Service-Key` / `X-Tenant-Id` / `X-Actor-Id` 头。

### 模式 B：浏览器直连与 Agent 调用（短效 Capability Token JWT）

适用于 **浏览器 REST / Collabora WOPI / DSH `rmcp` MCP 工具**。上层控制面在裁决完权限后签发一张短效 JWT（推荐 Ed25519 或 HMAC-SHA256，TTL 5~30 分钟，WOPI 编辑场景 30~60 分钟）：

```json
{
  "iss": "control-plane",
  "jti": "tok_01j...",
  "tenant_id": "t_acme",
  "actor_id": "u_zhangsan",
  "actor_display_name": "张三",
  "dsh_session_id": "sess_abc123",
  "allowed_projects": ["proj_001"],
  "caps": ["read", "preview", "upload", "wopi_write", "agent_write"],
  "dlp": {
    "allow_download": false,
    "allow_print": false,
    "allow_copy": false,
    "watermark": "张三 | 2026-12-22"
  },
  "exp": 1766376000
}
```

### 7 项精简原子能力（`caps`）

| 能力标识 | 对应动作 |
| :--- | :--- |
| `read` | 列举项目/目录/文件元信息、Agent 分片读取文本与派生件 |
| `preview` | 获取在线预览与音视频 HTTP Range 播放凭证 |
| `download` | 签发原文件短效下载 URL（受 `dlp.allow_download` 双重约束） |
| `upload` | 申请 S3 直传凭证并提交新文件/新版本 |
| `wopi_write` | 通过 Collabora Online 以可写模式打开并保存新版本 |
| `agent_write` | 通过 MCP `filebase_artifact_save_output` 归档 Agent 产出物 |
| `delete` | 软删除/恢复项目或文件（同时写 Outbox 清理 OpenViking） |

### 3 步极简验签与秒级吊销

1. **验签名与过期时间**（`jsonwebtoken`）→ 查 Redis `jti` 黑名单（命中立即 `401`）。
2. **验隔离与范围**：所有 SQL 强制带 `WHERE tenant_id = claims.tenant_id`，且目标 `project_id` 必须位于 `claims.allowed_projects` 内（阻断 Prompt Injection 跨项目越权）。
3. **验能力与 DLP**：确认 `claims.caps` 含当前操作所需能力，并强制执行 `claims.dlp`（如 `allow_download = false` 硬阻断原文件下载 URL 签发）。

- **秒级撤权接口**：上层控制面移除成员或封禁用户时，调用 `POST /internal/tokens/revoke`（携带 `jti` 或 `actor_id + project_id` 撤销时间戳）写入 Redis，既有令牌立即失效。

---

## 4. 轻量只追加审计事件（`audit_events`）

- **核心记录范围**：上传 / 版本新建 / 下载（及 DLP 拒绝）/ 预览 / WOPI 打开保存与锁冲突 / DSH `@` 引用 / Agent 产物归档 / 软删恢复 / 令牌吊销与越权拒绝 / OpenViking 同步与删除 / GPU 解析完成与降级。
- **数据库层不可变**：`audit_events` 按月 Range 分区；控制面数据库账号仅授 **`INSERT`、`SELECT` 权限，物理回收 `UPDATE` / `DELETE` / `TRUNCATE`**。
- **双通道消费**：
  1. 保留在本库供排障与按月导出归档；
  2. 同时通过结构化 JSON 日志或可选的异步 Webhook Relay（按 `forwarded_at IS NULL` 批量投递）实时汇聚至**上层控制面统一审计中心**。
