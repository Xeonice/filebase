-- Filebase M0 初始化迁移：9 张核心表（纯引擎定位，无用户/RBAC 表）
-- 所有业务表均携带 tenant_id TEXT NOT NULL 作为租户隔离键，严禁跨租户物理去重。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. 项目/合集表（类 Claude Projects 逻辑容器）
CREATE TABLE IF NOT EXISTS projects (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   TEXT NOT NULL,
    name                        TEXT NOT NULL,
    description                 TEXT NOT NULL DEFAULT '',
    sync_to_openviking_default  BOOLEAN NOT NULL DEFAULT false,
    dlp_defaults                JSONB NOT NULL DEFAULT '{"allow_download": true, "allow_print": false, "allow_copy": false, "watermark": true}'::jsonb,
    created_by                  TEXT NOT NULL,
    archived_at                 TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_projects_tenant
    ON projects (tenant_id)
    WHERE archived_at IS NULL;

-- 2. 文件夹表（项目内多级目录树）
CREATE TABLE IF NOT EXISTS folders (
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_folder_sibling
    ON folders (project_id, COALESCE(parent_id, '00000000-0000-0000-0000-000000000000'::uuid), name)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_folders_project
    ON folders (tenant_id, project_id)
    WHERE deleted_at IS NULL;

-- 3. 物理对象表（严格租户内 SHA-256 去重 + 引用计数 + 病毒扫描状态）
CREATE TABLE IF NOT EXISTS storage_blobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    sha256          CHAR(64) NOT NULL,
    size_bytes      BIGINT NOT NULL CHECK (size_bytes >= 0),
    mime_type       TEXT NOT NULL,
    s3_bucket       TEXT NOT NULL,
    s3_key          TEXT NOT NULL,
    ref_count       INT NOT NULL DEFAULT 0 CHECK (ref_count >= 0),
    av_scan_status  TEXT NOT NULL DEFAULT 'skipped' CHECK (av_scan_status IN ('pending', 'clean', 'infected', 'skipped')),
    av_scanned_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, sha256)
);

-- 4. 资料/产物主表（显式区分用户资料与 Agent 产出物）
CREATE TABLE IF NOT EXISTS artifacts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           TEXT NOT NULL,
    project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    folder_id           UUID REFERENCES folders(id) ON DELETE SET NULL,
    name                TEXT NOT NULL,
    origin              TEXT NOT NULL CHECK (origin IN ('user_upload', 'agent_output', 'imported')),
    category            TEXT NOT NULL CHECK (category IN ('source', 'deliverable')),
    current_version_id  UUID,
    tags                TEXT[] NOT NULL DEFAULT '{}',
    dsh_session_id      TEXT,
    agent_run_id        TEXT,
    prompt_ref          TEXT,
    sync_to_openviking  BOOLEAN NOT NULL DEFAULT false,
    openviking_uri      TEXT,
    openviking_status   TEXT NOT NULL DEFAULT 'disabled' CHECK (openviking_status IN ('disabled', 'pending', 'synced', 'failed', 'deleted')),
    dlp_policy          JSONB,
    created_by          TEXT NOT NULL,
    deleted_at          TIMESTAMPTZ,
    purge_after         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_artifacts_project_active
    ON artifacts (tenant_id, project_id, folder_id)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_artifacts_session
    ON artifacts (tenant_id, dsh_session_id)
    WHERE dsh_session_id IS NOT NULL;

-- 5. 不可变版本表
CREATE TABLE IF NOT EXISTS artifact_versions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    artifact_id     UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    version_no      INT NOT NULL CHECK (version_no > 0),
    blob_id         UUID NOT NULL REFERENCES storage_blobs(id),
    size_bytes      BIGINT NOT NULL CHECK (size_bytes >= 0),
    mime_type       TEXT NOT NULL,
    sha256          CHAR(64) NOT NULL,
    source_kind     TEXT NOT NULL CHECK (source_kind IN ('upload', 'wopi_save', 'agent_write', 'restore')),
    comment         TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (artifact_id, version_no)
);

-- 延迟添加 artifacts.current_version_id -> artifact_versions(id) 外键（幂等）
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'fk_artifacts_current_version'
    ) THEN
        ALTER TABLE artifacts
            ADD CONSTRAINT fk_artifacts_current_version
            FOREIGN KEY (current_version_id)
            REFERENCES artifact_versions(id)
            ON DELETE SET NULL
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END $$;

-- 6. 派生件表（仅存渲染/转写/解析结果，严禁存向量）
CREATE TABLE IF NOT EXISTS artifact_renditions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    artifact_id     UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    version_id      UUID NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('thumbnail', 'pdf_preview', 'parsed_markdown', 'transcript', 'transcoded_mp4', 'keyframes')),
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'ready', 'failed', 'skipped')),
    parser_engine   TEXT NOT NULL,
    parser_version  TEXT,
    blob_id         UUID REFERENCES storage_blobs(id),
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (version_id, kind, parser_engine)
);

-- 7. WOPI 写锁持久化兜底表（配合 Redis 30m 热锁）
CREATE TABLE IF NOT EXISTS wopi_locks (
    artifact_id     UUID PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
    tenant_id       TEXT NOT NULL,
    lock_id         TEXT NOT NULL,
    holder_actor_id TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 8. 事务发件箱表（驱动 OpenViking 同步、GPU 串行解析与上层审计回调）
CREATE TABLE IF NOT EXISTS outbox_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    aggregate_id    UUID NOT NULL,
    payload         JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'done', 'dead_letter')),
    retry_count     INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_outbox_pending
    ON outbox_events (status, next_retry_at)
    WHERE status IN ('pending', 'processing');

-- 9. 轻量只追加审计事件表（按月 Range 分区；生产应用账号应回收 UPDATE/DELETE/TRUNCATE）
CREATE TABLE IF NOT EXISTS audit_events (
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
    forwarded_at    TIMESTAMPTZ,
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_time
    ON audit_events (tenant_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_unforwarded
    ON audit_events (occurred_at)
    WHERE forwarded_at IS NULL;

-- 按月自动创建 audit_events 子分区函数（幂等）
CREATE OR REPLACE FUNCTION ensure_audit_events_partition(target_date DATE)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
    month_start TIMESTAMPTZ := date_trunc('month', target_date::timestamp AT TIME ZONE 'UTC');
    month_end   TIMESTAMPTZ := month_start + INTERVAL '1 month';
    part_name   TEXT := format('audit_events_%s', to_char(month_start AT TIME ZONE 'UTC', 'YYYY_MM'));
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)',
        part_name,
        month_start,
        month_end
    );
    RETURN part_name;
END;
$$;

-- 初始化当月与未来 2 个月的审计分区，确保开箱即可写入
SELECT ensure_audit_events_partition((now() AT TIME ZONE 'UTC')::date);
SELECT ensure_audit_events_partition(((now() AT TIME ZONE 'UTC') + INTERVAL '1 month')::date);
SELECT ensure_audit_events_partition(((now() AT TIME ZONE 'UTC') + INTERVAL '2 months')::date);
