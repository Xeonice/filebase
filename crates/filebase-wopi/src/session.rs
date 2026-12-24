use chrono::{Duration, Utc};
use filebase_core::{
    AppError, AuditOutcome, Capability, DlpPolicy, RequestPrincipal, WOPI_TOKEN_ISSUER,
    WopiTokenClaims,
};
use filebase_engine::artifacts::{fetch_artifact_for_tenant, fetch_version_with_blob};
use filebase_engine::audit::{AuditWrite, record_audit};
use filebase_engine::{AuthContext, FilebaseEngine};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Default, Deserialize)]
pub struct OpenWopiSessionInput {
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WopiSessionResponse {
    pub artifact_id: Uuid,
    pub access_token: String,
    pub access_token_ttl_ms: u64,
    pub wopi_src: String,
    pub editor_url: String,
    pub can_write: bool,
    pub dlp: DlpPolicy,
}

pub async fn open_wopi_session(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    input: OpenWopiSessionInput,
) -> Result<WopiSessionResponse, AppError> {
    let mode = input
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("view");
    let can_write = match mode {
        "view" => false,
        "edit" => true,
        other => {
            return Err(AppError::BadRequest(format!(
                "invalid wopi session mode '{other}', expected 'view' or 'edit'"
            )));
        }
    };

    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, false).await?;
    let aid_str = artifact_id.to_string();

    if !ctx.principal.is_trusted()
        && let Some(reason) = filebase_engine::auth::check_revoked(
            engine,
            ctx.tenant_id(),
            ctx.actor_id(),
            Some(&artifact.project_id.to_string()),
            ctx.principal.iat(),
            ctx.principal.authz_epoch(),
            ctx.principal.jti(),
        )
        .await?
    {
        let _ = record_audit(
            &engine.db,
            AuditWrite {
                tenant_id: ctx.tenant_id(),
                actor_id: Some(ctx.actor_id()),
                actor_type: ctx.actor_type(),
                dsh_session_id: ctx.session_id(),
                agent_run_id: None,
                request_id: &ctx.request_id,
                action: "auth.token_revoked",
                resource_type: "artifact",
                resource_id: &aid_str,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({
                    "surface": "wopi_session",
                    "project_id": artifact.project_id,
                    "reason": reason
                }),
            },
        )
        .await;
        return Err(AppError::Unauthorized(reason));
    }

    if let Err(err) = ctx
        .principal
        .require_project_cap(artifact.project_id, Capability::Preview)
    {
        audit_denied(engine, ctx, &aid_str, artifact.project_id, "Preview", &err).await;
        return Err(err);
    }

    if can_write
        && let Err(err) = ctx
            .principal
            .require_project_cap(artifact.project_id, Capability::WopiWrite)
    {
        audit_denied(
            engine,
            ctx,
            &aid_str,
            artifact.project_id,
            "WopiWrite",
            &err,
        )
        .await;
        return Err(err);
    }

    let version_id = artifact
        .current_version_id
        .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} has no versions")))?;
    let (_version, _s3_key, av_status) =
        fetch_version_with_blob(&engine.db, ctx.tenant_id(), version_id).await?;
    if av_status == "infected" {
        return Err(AppError::Forbidden(
            "artifact blob is flagged as infected".to_owned(),
        ));
    }

    let dlp = merge_dlp(ctx.principal.dlp(), artifact.dlp_policy.as_ref());
    let ttl_secs = engine.config.wopi_token_ttl_secs;
    let exp = (Utc::now() + Duration::seconds(ttl_secs as i64)).timestamp() as usize;
    let actor_display_name = match &ctx.principal {
        RequestPrincipal::Capability(claims) => claims
            .actor_display_name
            .clone()
            .or_else(|| Some(claims.actor_id.clone())),
        RequestPrincipal::Trusted { actor_id, .. } => Some(actor_id.clone()),
    };

    let wopi_claims = WopiTokenClaims {
        iss: WOPI_TOKEN_ISSUER.to_owned(),
        jti: format!("wopi_{}", Uuid::now_v7()),
        source_jti: ctx.principal.jti().map(ToOwned::to_owned),
        source_iat: ctx.principal.iat(),
        source_authz_epoch: ctx.principal.authz_epoch(),
        tenant_id: ctx.tenant_id().to_owned(),
        actor_id: ctx.actor_id().to_owned(),
        actor_display_name,
        dsh_session_id: ctx.session_id().map(ToOwned::to_owned),
        project_id: artifact.project_id,
        artifact_id,
        can_write,
        dlp: DlpPolicy {
            watermark: dlp.non_empty_watermark(),
            ..dlp
        },
        exp,
    };

    let access_token = engine.auth.sign_wopi_jwt(&wopi_claims)?;
    let wopi_src = format!(
        "{}/wopi/files/{artifact_id}",
        engine.config.wopi_base_url.trim_end_matches('/')
    );
    let encoded_src = utf8_percent_encode(&wopi_src, NON_ALPHANUMERIC).to_string();
    let permission = if can_write { "edit" } else { "readonly" };
    let editor_url = format!(
        "{}/browser/dist/cool.html?WOPISrc={encoded_src}&permission={permission}",
        engine.config.collabora_public_url.trim_end_matches('/')
    );

    record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "artifact.wopi_session_opened",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": artifact.project_id,
                "mode": mode,
                "can_write": can_write,
                "ttl_secs": ttl_secs,
                "dlp": dlp
            }),
        },
    )
    .await?;

    Ok(WopiSessionResponse {
        artifact_id,
        access_token,
        access_token_ttl_ms: ttl_secs * 1_000,
        wopi_src,
        editor_url,
        can_write,
        dlp,
    })
}

fn merge_dlp(jwt_dlp: Option<&DlpPolicy>, artifact_dlp: Option<&serde_json::Value>) -> DlpPolicy {
    let base = jwt_dlp.cloned().unwrap_or_default();
    let art_download = artifact_dlp
        .and_then(|v| v.get("allow_download"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let art_print = artifact_dlp
        .and_then(|v| v.get("allow_print"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let art_copy = artifact_dlp
        .and_then(|v| v.get("allow_copy"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let art_watermark = artifact_dlp
        .and_then(|v| v.get("watermark"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    DlpPolicy {
        allow_download: base.allow_download && art_download,
        allow_print: base.allow_print && art_print,
        allow_copy: base.allow_copy && art_copy,
        watermark: base.watermark.or(art_watermark),
    }
}

async fn audit_denied(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    resource_id: &str,
    project_id: Uuid,
    required_cap: &str,
    err: &AppError,
) {
    let _ = record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "access.denied",
            resource_type: "artifact",
            resource_id,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Denied,
            details: serde_json::json!({
                "project_id": project_id,
                "required_cap": required_cap,
                "required_perm": err.required_perm(),
                "reason": err.to_string()
            }),
        },
    )
    .await;
}
