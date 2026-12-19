use actix_web::{HttpRequest, HttpResponse, Responder, web};
use std::sync::Arc;

use parking_lot::RwLock;
use serde::Deserialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use std::time::Duration;
use tracing::warn;

use crate::acl::SharedAcl;
use crate::activity::ActivityLog;
use crate::auth::{
    AuthState, LoginThrottle, SESSION_COOKIE_NAME, SESSION_MAX_AGE_SECS, encode_secret,
};
use crate::config::UpstreamConfig;
use crate::db::{self, DbError, DbPool};
use crate::forwarder::{ForwardStrategy, ParallelForwarder};
use crate::handler::{BlockResponseMode, SharedBlockResponseMode};
use crate::lists::{AllowlistStore, BlocklistStore, DomainStore};
use crate::stats::QueryLog;
use crate::sync::SharedSyncState;
use crate::update;

#[derive(Debug, Deserialize)]
struct SettingUpdate {
    key: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct DomainAdd {
    domain: String,
}

#[derive(Debug, Deserialize)]
struct BulkImport {
    content: Option<String>,
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpstreamAdd {
    address: String,
    port: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct RewriteAdd {
    domain: String,
    ipv4: Option<String>,
    ipv6: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DomainQuery {
    search: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct StatsQuery {
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct TrendQuery {
    days: Option<u64>,
}
#[derive(Debug, Deserialize)]
struct QueryLogQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct LoginPayload {
    password: String,
}

#[derive(Debug, Deserialize)]
struct ChangePasswordPayload {
    current_password: String,
    new_password: String,
}

/// ACL check helper — logs rejection and returns false if not allowed.
fn check_acl(req: &HttpRequest, acl: &SharedAcl) -> bool {
    if let Some(addr) = req.peer_addr() {
        let acl_guard = acl.read();
        if !acl_guard.is_allowed(addr.ip()) {
            warn!("Web ACL rejected: {}", addr.ip());
            return false;
        }
    }
    true
}

/// Schedule a process restart after a short delay.
/// Used by settings changes and in-place updates; relies on the service
/// supervisor (OpenRC/systemd) to respawn the binary.
fn schedule_restart(reason: &str, delay: Duration) {
    let reason = reason.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        tracing::info!("Restarting RustBlocker: {}", reason);
        std::process::exit(0);
    });
}

const ALLOWED_SETTING_KEYS: &[&str] = &[
    "listen_address",
    "listen_port",
    "sinkhole_ipv4",
    "sinkhole_ipv6",
    "block_response_mode",
    "log_level",
    "upstream_timeout_secs",
    "forward_strategy",
    "adaptive_hedge_delay_ms",
    "allowed_networks",
    "stats_retention_days",
    "domain",
    "acme_email",
    "acme_directory_url",
    "cloudflare_api_token",
    "wildcard_cert",
];

fn is_allowed_setting_key(key: &str) -> bool {
    ALLOWED_SETTING_KEYS.contains(&key)
}

fn api_http_client() -> &'static reqwest::Client {
    static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("build API HTTP client")
    });
    &CLIENT
}

/// Resolve import content from either inline content or an HTTP(S) URL.
async fn resolve_import_content(body: &BulkImport) -> Result<String, String> {
    if let Some(url) = &body.url {
        db::fetch_source(url).await
    } else if let Some(content) = &body.content {
        Ok(content.clone())
    } else {
        Err("no content or url provided".to_string())
    }
}

enum DbRequestError {
    Task(tokio::task::JoinError),
    Database(DbError),
}

impl DbRequestError {
    fn into_response(self) -> HttpResponse {
        let message = match self {
            Self::Task(error) => format!("database task failed: {error}"),
            Self::Database(error) => format!("database error: {error}"),
        };
        HttpResponse::InternalServerError().json(serde_json::json!({"error": message}))
    }
}

async fn db_blocking<T, F>(f: F) -> Result<T, DbRequestError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, DbError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(DbRequestError::Task)?
        .map_err(DbRequestError::Database)
}

async fn persist_setting(pool: &DbPool, key: &str, value: &str) -> Result<(), DbRequestError> {
    let pool = pool.clone();
    let key = key.to_string();
    let value = value.to_string();
    db_blocking(move || db::set_setting(&pool, &key, &value)).await
}

/// Insert a domain into the correct set (exact or wildcard) of a DomainStore.
fn insert_domain(store: &mut DomainStore, domain: &str) {
    store.insert(domain);
}

fn merge_domain_store(store: &mut DomainStore, imported: DomainStore) {
    store.merge(imported);
}

/// Remove a domain from both sets of a DomainStore.
fn remove_domain(store: &mut DomainStore, domain: &str) {
    store.remove(domain);
}

// --- Settings ---

async fn get_settings(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    let settings = match db_blocking(move || db::get_settings(&pool)).await {
        Ok(settings) => settings,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(settings)
}

// --- ACME endpoints ---

#[derive(Debug, Deserialize)]
struct CertificateRequest {
    domain: String,
    wildcard: Option<bool>,
}

async fn request_certificate(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    activity_log: web::Data<ActivityLog>,
    body: web::Json<CertificateRequest>,
) -> HttpResponse {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let api_token = match db_blocking({
        let pool = pool.get_ref().clone();
        move || Ok(db::get_setting(&pool, "cloudflare_api_token"))
    })
    .await
    {
        Ok(Some(token)) if !token.is_empty() => token,
        Ok(_) => {
            activity_log.error(
                "cert",
                "Request Certificate",
                "Cloudflare API token not configured",
            );
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Cloudflare API token not configured"
            }));
        }
        Err(error) => return error.into_response(),
    };

    let acme_email = match db_blocking({
        let pool = pool.get_ref().clone();
        move || Ok(db::get_setting(&pool, "acme_email"))
    })
    .await
    {
        Ok(Some(email)) if !email.is_empty() => email,
        Ok(_) => {
            activity_log.error("cert", "Request Certificate", "ACME email not configured");
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "ACME email not configured"
            }));
        }
        Err(error) => return error.into_response(),
    };

    let directory_url = db_blocking({
        let pool = pool.get_ref().clone();
        move || Ok(db::get_setting(&pool, "acme_directory_url"))
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| "https://acme-v02.api.letsencrypt.org/directory".to_string());

    let domain = body.domain.clone();
    let domain_for_response = domain.clone();
    let wildcard = body.wildcard.unwrap_or(false);
    let op_id = format!(
        "cert-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );

    activity_log.info(
        &op_id,
        "Request Certificate",
        &format!("Request started for: {}", domain),
    );

    let log_clone = activity_log.into_inner();
    let op_id_for_spawn = op_id.clone();
    let pool_clone = pool.clone();

    tokio::spawn(async move {
        let log_ref: &ActivityLog = &log_clone;
        // Clear any stale error from previous attempts
        if let Err(e) = persist_setting_warn(&pool_clone, "acme_error", "").await {
            tracing::warn!("db set_setting failed: {e}");
        }
        match request_certificate_impl(
            &pool_clone,
            &domain,
            wildcard,
            &api_token,
            &acme_email,
            &directory_url,
            Some(log_ref),
            &op_id_for_spawn,
        )
        .await
        {
            Ok(_) => {
                if let Err(e) = persist_setting_warn(&pool_clone, "acme_error", "").await {
                    tracing::warn!("db set_setting failed: {e}");
                }
                log_clone.success(
                    &op_id_for_spawn,
                    "Request Certificate",
                    "Certificate stored successfully!",
                );
                log_clone.warning(
                    &op_id_for_spawn,
                    "Request Certificate",
                    "Restarting server to enable HTTPS...",
                );
                schedule_restart("certificate stored; enabling HTTPS", Duration::from_secs(3));
            }
            Err(e) => {
                let msg = format!("{}", e);
                if let Err(e) = persist_setting_warn(&pool_clone, "acme_error", &msg).await {
                    tracing::warn!("db set_setting failed: {e}");
                }
                log_clone.error(
                    &op_id_for_spawn,
                    "Request Certificate",
                    &format!("Failed: {}", e),
                );
            }
        }
    });

    HttpResponse::Accepted().json(serde_json::json!({
        "message": "Certificate request started",
        "domain": domain_for_response,
        "op_id": op_id
    }))
}

async fn renew_certificate(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    activity_log: web::Data<ActivityLog>,
    body: web::Json<CertificateRequest>,
) -> HttpResponse {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    let api_token = match db_blocking({
        let pool = pool.get_ref().clone();
        move || Ok(db::get_setting(&pool, "cloudflare_api_token"))
    })
    .await
    {
        Ok(Some(token)) if !token.is_empty() => token,
        Ok(_) => {
            activity_log.error(
                "renew",
                "Force Renewal",
                "Cloudflare API token not configured",
            );
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Cloudflare API token not configured"
            }));
        }
        Err(error) => return error.into_response(),
    };

    let acme_email = match db_blocking({
        let pool = pool.get_ref().clone();
        move || Ok(db::get_setting(&pool, "acme_email"))
    })
    .await
    {
        Ok(Some(email)) if !email.is_empty() => email,
        Ok(_) => {
            activity_log.error("renew", "Force Renewal", "ACME email not configured");
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "ACME email not configured"
            }));
        }
        Err(error) => return error.into_response(),
    };

    let directory_url = db_blocking({
        let pool = pool.get_ref().clone();
        move || Ok(db::get_setting(&pool, "acme_directory_url"))
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| "https://acme-v02.api.letsencrypt.org/directory".to_string());

    let domain = body.domain.clone();
    let domain_for_response = domain.clone();
    let wildcard = body.wildcard.unwrap_or(false);
    let op_id = format!(
        "renew-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );

    activity_log.info(
        &op_id,
        "Force Renewal",
        &format!("Renewal started for: {}", domain),
    );

    let log_clone = activity_log.into_inner();
    let op_id_for_spawn = op_id.clone();
    let pool_clone = pool.clone();

    tokio::spawn(async move {
        let log_ref: &ActivityLog = &log_clone;
        // Clear any stale error from previous attempts
        if let Err(e) = persist_setting_warn(&pool_clone, "acme_error", "").await {
            tracing::warn!("db set_setting failed: {e}");
        }
        match request_certificate_impl(
            &pool_clone,
            &domain,
            wildcard,
            &api_token,
            &acme_email,
            &directory_url,
            Some(log_ref),
            &op_id_for_spawn,
        )
        .await
        {
            Ok(_) => {
                if let Err(e) = persist_setting_warn(&pool_clone, "acme_error", "").await {
                    tracing::warn!("db set_setting failed: {e}");
                }
                log_clone.success(
                    &op_id_for_spawn,
                    "Force Renewal",
                    "Certificate renewed successfully!",
                );
                log_clone.warning(
                    &op_id_for_spawn,
                    "Force Renewal",
                    "Restarting server to reload HTTPS certificate...",
                );
                schedule_restart(
                    "certificate renewed; reloading HTTPS",
                    Duration::from_secs(3),
                );
            }
            Err(e) => {
                let msg = format!("{}", e);
                if let Err(e) = persist_setting_warn(&pool_clone, "acme_error", &msg).await {
                    tracing::warn!("db set_setting failed: {e}");
                }
                log_clone.error(&op_id_for_spawn, "Force Renewal", &format!("Failed: {}", e));
            }
        }
    });

    HttpResponse::Accepted().json(serde_json::json!({
        "message": "Certificate renewal started",
        "domain": domain_for_response,
        "op_id": op_id
    }))
}

/// Background task to request certificate via ACME.
#[allow(clippy::too_many_arguments)]
async fn request_certificate_impl(
    pool: &DbPool,
    domain: &str,
    wildcard: bool,
    api_token: &str,
    acme_email: &str,
    directory_url: &str,
    log: Option<&ActivityLog>,
    op_id: &str,
) -> anyhow::Result<()> {
    use crate::acme::AcmeManager;
    use crate::cloudflare::CloudflareClient;
    use std::sync::Arc;

    let cloudflare = Arc::new(CloudflareClient::new(api_token.to_string())?);

    let acme = AcmeManager::new(
        directory_url.to_string(),
        acme_email.to_string(),
        cloudflare,
    );

    let saved_creds = db_blocking({
        let pool = pool.clone();
        move || Ok(db::get_setting(&pool, "acme_account_credentials"))
    })
    .await
    .ok()
    .flatten();

    let order = acme
        .order_certificate(domain, wildcard, saved_creds.as_deref(), log, op_id)
        .await?;

    let expires_at = parse_certificate_expiry(&order.cert_chain_pem)?;

    let pool_for_store = pool.clone();
    let domain_for_store = domain.to_string();
    let private_key = order.private_key_pem;
    let certificate = order.cert_chain_pem;
    let new_creds = order.new_account_credentials_json;
    tokio::task::spawn_blocking(move || {
        if let Some(creds_json) = new_creds
            && let Err(e) =
                db::set_setting(&pool_for_store, "acme_account_credentials", &creds_json)
        {
            tracing::warn!("Failed to persist ACME account credentials: {e}");
        }
        db::store_certificate(
            &pool_for_store,
            &domain_for_store,
            &private_key,
            &certificate,
            expires_at,
        )
        .map_err(|e| format!("Database error: {e}"))
    })
    .await
    .map_err(|e| anyhow::anyhow!("database task failed: {e}"))?
    .map_err(|e| anyhow::anyhow!(e))?;

    Ok(())
}

/// Parse certificate expiry from PEM.
fn parse_certificate_expiry(cert_pem: &[u8]) -> anyhow::Result<i64> {
    use x509_parser::prelude::*;

    let pem_parsed =
        ::pem::parse(cert_pem).map_err(|e| anyhow::anyhow!("Failed to parse PEM: {}", e))?;
    let cert = X509Certificate::from_der(pem_parsed.contents())?.1;

    // Convert ASN1Time to Unix timestamp
    let not_after = cert.validity().not_after.timestamp();

    Ok(not_after)
}

async fn persist_setting_warn(pool: &DbPool, key: &str, value: &str) -> Result<(), String> {
    let pool = pool.clone();
    let key = key.to_string();
    let value = value.to_string();
    db_blocking(move || db::set_setting(&pool, &key, &value))
        .await
        .map_err(|e| match e {
            DbRequestError::Task(err) => err.to_string(),
            DbRequestError::Database(err) => err.to_string(),
        })
}

async fn certificate_status(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    let pool_for_status = pool.get_ref().clone();
    let (domain, acme_error, cert_status) = match db_blocking(move || {
        let domain = db::get_setting(&pool_for_status, "domain");
        let acme_error = db::get_setting(&pool_for_status, "acme_error").unwrap_or_default();
        let cert_status = domain
            .as_deref()
            .and_then(|d| db::get_certificate_status(&pool_for_status, d));
        Ok((domain, acme_error, cert_status))
    })
    .await
    {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };

    let renewal_policy = serde_json::json!({
        "auto_renewal_threshold_days": crate::renewal::AUTO_RENEWAL_THRESHOLD_DAYS,
        "auto_renewal_interval_hours": crate::renewal::AUTO_RENEWAL_INTERVAL_HOURS,
    });

    match domain {
        Some(_) => match cert_status {
            Some(mut status) => {
                let has_certificate = status
                    .get("has_certificate")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                status["auto_renewal_enabled"] = serde_json::json!(has_certificate);
                merge_status_object(&mut status, &renewal_policy);
                if !acme_error.is_empty() {
                    status["acme_error"] = serde_json::json!(acme_error);
                }
                HttpResponse::Ok().json(status)
            }
            None => {
                let mut resp = serde_json::json!({"has_certificate": false});
                resp["auto_renewal_enabled"] = serde_json::json!(false);
                merge_status_object(&mut resp, &renewal_policy);
                if !acme_error.is_empty() {
                    resp["acme_error"] = serde_json::json!(acme_error);
                }
                HttpResponse::Ok().json(resp)
            }
        },
        None => HttpResponse::Ok().json(serde_json::json!({
            "has_certificate": false,
            "error": "No domain configured",
            "auto_renewal_enabled": false,
            "auto_renewal_threshold_days": crate::renewal::AUTO_RENEWAL_THRESHOLD_DAYS,
            "auto_renewal_interval_hours": crate::renewal::AUTO_RENEWAL_INTERVAL_HOURS,
        })),
    }
}

fn merge_status_object(target: &mut serde_json::Value, source: &serde_json::Value) {
    if let (Some(target), Some(source)) = (target.as_object_mut(), source.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
}

// --- Activity Stream ---

async fn activity_stream(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    activity_log: web::Data<ActivityLog>,
) -> HttpResponse {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    let rx = activity_log.subscribe();

    let stream = futures::stream::unfold(rx, |mut rx| async {
        match rx.recv().await {
            Ok(entry) => {
                let json = serde_json::to_string(&entry).unwrap_or_default();
                Some((
                    Ok::<_, actix_web::Error>(actix_web::web::Bytes::from(format!(
                        "data: {json}\n\n"
                    ))),
                    rx,
                ))
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                Some((Ok(actix_web::web::Bytes::from(": lagged\n\n")), rx))
            }
            Err(_) => None,
        }
    });

    HttpResponse::Ok()
        .insert_header(("Content-Type", "text/event-stream"))
        .insert_header(("Cache-Control", "no-cache"))
        .insert_header(("X-Accel-Buffering", "no"))
        .streaming(stream)
}

// --- Cloudflare Test Connection ---

#[derive(Debug, Deserialize)]
struct CloudflareTestRequest {
    api_token: String,
}

async fn test_cloudflare_connection(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    activity_log: web::Data<ActivityLog>,
    body: web::Json<CloudflareTestRequest>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    activity_log.info(
        "cf-test",
        "Test Connection",
        "Testing Cloudflare API token...",
    );

    let result = api_http_client()
        .get("https://api.cloudflare.com/client/v4/zones?per_page=1")
        .header("Authorization", format!("Bearer {}", body.api_token))
        .send()
        .await;

    match result {
        Ok(resp) if resp.status().is_success() => {
            activity_log.success(
                "cf-test",
                "Test Connection",
                "Cloudflare API token is valid!",
            );
            HttpResponse::Ok().json(serde_json::json!({"ok": true}))
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let msg = if status == 401 || status == 403 {
                format!(
                    "Authentication failed (HTTP {}) — check token permissions",
                    status
                )
            } else {
                format!("Cloudflare API returned HTTP {}", status)
            };
            activity_log.error("cf-test", "Test Connection", &msg);
            HttpResponse::Ok().json(serde_json::json!({"ok": false, "error": msg}))
        }
        Err(e) => {
            let msg = format!("Connection failed: {}", e);
            activity_log.error("cf-test", "Test Connection", &msg);
            HttpResponse::Ok().json(serde_json::json!({"ok": false, "error": msg}))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn update_setting(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    activity_log: web::Data<ActivityLog>,
    sinkhole_ipv4: web::Data<Arc<RwLock<Ipv4Addr>>>,
    sinkhole_ipv6: web::Data<Arc<RwLock<Ipv6Addr>>>,
    block_response_mode: web::Data<SharedBlockResponseMode>,
    forwarder: web::Data<Arc<RwLock<ParallelForwarder>>>,
    query_log: web::Data<QueryLog>,
    body: web::Json<SettingUpdate>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    if !is_allowed_setting_key(&body.key) {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": format!("disallowed setting key: {}", body.key)}));
    }
    if body.key == "cloudflare_api_token" && body.value == "***masked***" {
        return HttpResponse::BadRequest().json(
            serde_json::json!({"error": "refusing to overwrite token with masked placeholder"}),
        );
    }

    let strategy = if body.key == "forward_strategy" {
        match body.value.parse::<ForwardStrategy>() {
            Ok(value) => Some(value),
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "invalid forward_strategy"}));
            }
        }
    } else {
        None
    };
    let response_mode = if body.key == "block_response_mode" {
        match body.value.parse::<BlockResponseMode>() {
            Ok(value) => Some(value),
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "invalid block_response_mode"}));
            }
        }
    } else {
        None
    };
    let hedge_delay = if body.key == "adaptive_hedge_delay_ms" {
        match body.value.parse::<u64>() {
            Ok(value) => Some(value),
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "invalid adaptive_hedge_delay_ms"}));
            }
        }
    } else {
        None
    };
    let parsed_acl = if body.key == "allowed_networks" {
        match crate::acl::Acl::parse(&body.value) {
            Ok(value) => Some(value),
            Err(error) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": error.to_string()}));
            }
        }
    } else {
        None
    };
    let parsed_sinkhole_v4 = if body.key == "sinkhole_ipv4" {
        match body.value.parse::<Ipv4Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "invalid sinkhole_ipv4"}));
            }
        }
    } else {
        None
    };
    let parsed_sinkhole_v6 = if body.key == "sinkhole_ipv6" {
        match body.value.parse::<Ipv6Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "invalid sinkhole_ipv6"}));
            }
        }
    } else {
        None
    };
    let parsed_timeout_secs = if body.key == "upstream_timeout_secs" {
        match body.value.parse::<u64>() {
            Ok(secs) if secs >= 1 => Some(secs),
            _ => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "upstream_timeout_secs must be >= 1"}));
            }
        }
    } else {
        None
    };
    let parsed_retention_days = if body.key == "stats_retention_days" {
        match body.value.parse::<u64>() {
            Ok(days) => Some(days),
            Err(_) => {
                return HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "invalid stats_retention_days"}));
            }
        }
    } else {
        None
    };

    let restart_pending = body.key == "listen_address" || body.key == "listen_port";
    if restart_pending {
        let valid = match body.key.as_str() {
            "listen_address" => body.value.parse::<std::net::IpAddr>().is_ok(),
            "listen_port" => body.value.parse::<u16>().is_ok(),
            _ => false,
        };
        if !valid {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": format!("invalid {}: {}", body.key, body.value)
            }));
        }
    }

    let persisted_value = strategy
        .as_ref()
        .map(|value| value.as_str())
        .or_else(|| response_mode.as_ref().map(|value| value.as_str()))
        .unwrap_or(&body.value);
    if let Err(error) = persist_setting(&pool, &body.key, persisted_value).await {
        return error.into_response();
    }

    if let Some(strategy) = strategy {
        forwarder.write().set_strategy(strategy);
    } else if let Some(mode) = response_mode {
        *block_response_mode.write() = mode;
    } else if let Some(ms) = hedge_delay {
        forwarder.write().set_hedge_delay_ms(ms);
    } else if let Some(ip) = parsed_sinkhole_v4 {
        *sinkhole_ipv4.write() = ip;
    } else if let Some(ip) = parsed_sinkhole_v6 {
        *sinkhole_ipv6.write() = ip;
    } else if let Some(secs) = parsed_timeout_secs {
        forwarder.write().set_timeout(secs);
    } else if let Some(days) = parsed_retention_days {
        query_log.set_retention(days);
    } else if let Some(new_acl) = parsed_acl {
        *acl.write() = new_acl;
    }

    activity_log.info(
        "settings",
        "Save Settings",
        &format!("Setting saved: {} = {}", body.key, persisted_value),
    );
    if restart_pending {
        schedule_restart(
            &format!("{} changed to {}", body.key, body.value),
            Duration::from_secs(1),
        );
        HttpResponse::Ok().json(serde_json::json!({"ok": true, "restart_pending": true}))
    } else {
        HttpResponse::Ok().json(serde_json::json!({"ok": true}))
    }
}

// --- Upstreams ---

async fn get_upstreams(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    let upstreams = match db_blocking(move || db::get_upstreams(&pool)).await {
        Ok(upstreams) => upstreams,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(upstreams)
}
async fn add_upstream(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    forwarder: web::Data<Arc<RwLock<ParallelForwarder>>>,
    body: web::Json<UpstreamAdd>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let address = body.address.trim().to_string();
    if address.parse::<std::net::IpAddr>().is_err() {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "invalid upstream IP address"}));
    }
    let port = body.port.unwrap_or(53);
    if port == 0 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "port must be between 1 and 65535"}));
    }
    let pool_for_add = pool.get_ref().clone();
    let id = match db_blocking(move || db::add_upstream(&pool_for_add, &address, port)).await {
        Ok(id) => id,
        Err(error) => return error.into_response(),
    };
    reload_forwarder_async(pool.get_ref(), &forwarder).await;
    HttpResponse::Created().json(serde_json::json!({"id": id}))
}

async fn delete_upstream(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    forwarder: web::Data<Arc<RwLock<ParallelForwarder>>>,
    path: web::Path<i64>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let id = path.into_inner();
    let pool_for_del = pool.get_ref().clone();
    let ok = match db_blocking(move || db::delete_upstream(&pool_for_del, id)).await {
        Ok(ok) => ok,
        Err(error) => return error.into_response(),
    };
    if ok {
        reload_forwarder_async(pool.get_ref(), &forwarder).await;
        HttpResponse::Ok().json(serde_json::json!({"ok": true}))
    } else {
        HttpResponse::NotFound().json(serde_json::json!({"error": "not found"}))
    }
}

async fn reload_forwarder_async(pool: &DbPool, forwarder: &Arc<RwLock<ParallelForwarder>>) {
    let pool = pool.clone();
    let snapshot = db_blocking(move || {
        let db_upstreams = db::get_upstreams(&pool)?;
        let upstreams: Vec<UpstreamConfig> = db_upstreams
            .iter()
            .map(|u| UpstreamConfig {
                address: u.address.clone(),
                port: Some(u.port),
            })
            .collect();
        let timeout_secs: u64 = db::get_setting(&pool, "upstream_timeout_secs")
            .and_then(|s| s.parse().ok())
            .filter(|&secs| secs >= 1)
            .unwrap_or(5);
        let strategy = db::get_setting(&pool, "forward_strategy")
            .and_then(|s| s.parse().ok())
            .unwrap_or_default();
        let hedge_delay_ms = db::get_setting(&pool, "adaptive_hedge_delay_ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(crate::forwarder::DEFAULT_HEDGE_DELAY_MS);
        Ok((upstreams, timeout_secs, strategy, hedge_delay_ms))
    })
    .await;
    match snapshot {
        Ok((upstreams, timeout_secs, strategy, hedge_delay_ms)) => {
            if let Err(e) =
                forwarder
                    .write()
                    .reload(&upstreams, timeout_secs, strategy, hedge_delay_ms)
            {
                warn!("Failed to reload forwarder: {}", e);
            }
        }
        Err(_) => {
            warn!("Failed to load forwarder config from database");
        }
    }
}

// --- Blocklist domains ---

async fn get_blocklist(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    query: web::Query<DomainQuery>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let search = query.search.as_deref().unwrap_or("");
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    let search = search.to_string();
    let pool = pool.get_ref().clone();
    let (total, domains) = match db_blocking(move || {
        let total = db::count_domains_matching(&pool, "blocklist_domains", &search)?;
        let domains = db::search_domains(&pool, "blocklist_domains", &search, limit, offset)?;
        Ok((total, domains))
    })
    .await
    {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(serde_json::json!({
        "domains": domains,
        "total": total,
    }))
}

async fn add_blocklist_domain(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    body: web::Json<DomainAdd>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let Some(domain) = db::normalize_and_validate_domain(&body.domain) else {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "invalid domain name"}));
    };
    let _mutation_guard = db::lock_source_mutation().await;
    let pool = pool.get_ref().clone();
    let domain_for_db = domain.clone();
    let id = match db_blocking(move || db::add_domain(&pool, "blocklist_domains", &domain_for_db))
        .await
    {
        Ok(id) => id,
        Err(error) => return error.into_response(),
    };
    insert_domain(&mut blocklist.write(), &domain);
    HttpResponse::Created().json(serde_json::json!({"id": id}))
}

async fn delete_blocklist_domain(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    path: web::Path<i64>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let _mutation_guard = db::lock_source_mutation().await;
    let id = path.into_inner();
    let pool = pool.get_ref().clone();
    let domain = match db_blocking(move || {
        Ok(db::delete_domain_by_id(&pool, "blocklist_domains", id))
    })
    .await
    {
        Ok(domain) => domain,
        Err(error) => return error.into_response(),
    };
    match domain {
        Some(domain) => {
            remove_domain(&mut blocklist.write(), &domain);
            HttpResponse::Ok().json(serde_json::json!({"ok": true}))
        }
        None => HttpResponse::NotFound().json(serde_json::json!({"error": "not found"})),
    }
}

async fn bulk_import_blocklist(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    body: web::Json<BulkImport>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let content = match resolve_import_content(&body).await {
        Ok(content) if !content.is_empty() => content,
        Ok(_) => {
            return HttpResponse::BadRequest().json(serde_json::json!({"error": "empty content"}));
        }
        Err(error) => {
            return HttpResponse::BadRequest().json(serde_json::json!({"error": error}));
        }
    };
    let _mutation_guard = db::lock_source_mutation().await;
    let pool_for_import = pool.get_ref().clone();
    let import_result = match db_blocking(move || {
        db::bulk_import_domains_with_entries(&pool_for_import, "blocklist_domains", &content)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    let count = import_result.inserted;
    {
        let mut store = blocklist.write();
        merge_domain_store(&mut store, import_result.store);
    }
    HttpResponse::Ok().json(serde_json::json!({"imported": count}))
}

// --- Allowlist domains ---

async fn get_allowlist(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    query: web::Query<DomainQuery>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let search = query.search.as_deref().unwrap_or("");
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    let search = search.to_string();
    let pool = pool.get_ref().clone();
    let (total, domains) = match db_blocking(move || {
        let total = db::count_domains_matching(&pool, "allowlist_domains", &search)?;
        let domains = db::search_domains(&pool, "allowlist_domains", &search, limit, offset)?;
        Ok((total, domains))
    })
    .await
    {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(serde_json::json!({
        "domains": domains,
        "total": total,
    }))
}

async fn add_allowlist_domain(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    allowlist: web::Data<AllowlistStore>,
    body: web::Json<DomainAdd>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let Some(domain) = db::normalize_and_validate_domain(&body.domain) else {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "invalid domain name"}));
    };
    let _mutation_guard = db::lock_source_mutation().await;
    let pool = pool.get_ref().clone();
    let domain_for_db = domain.clone();
    let id = match db_blocking(move || db::add_domain(&pool, "allowlist_domains", &domain_for_db))
        .await
    {
        Ok(id) => id,
        Err(error) => return error.into_response(),
    };
    insert_domain(&mut allowlist.write(), &domain);
    HttpResponse::Created().json(serde_json::json!({"id": id}))
}

async fn delete_allowlist_domain(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    allowlist: web::Data<AllowlistStore>,
    path: web::Path<i64>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let _mutation_guard = db::lock_source_mutation().await;
    let id = path.into_inner();
    let pool = pool.get_ref().clone();
    let domain = match db_blocking(move || {
        Ok(db::delete_domain_by_id(&pool, "allowlist_domains", id))
    })
    .await
    {
        Ok(domain) => domain,
        Err(error) => return error.into_response(),
    };
    match domain {
        Some(domain) => {
            remove_domain(&mut allowlist.write(), &domain);
            HttpResponse::Ok().json(serde_json::json!({"ok": true}))
        }
        None => HttpResponse::NotFound().json(serde_json::json!({"error": "not found"})),
    }
}

async fn bulk_import_allowlist(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    allowlist: web::Data<AllowlistStore>,
    body: web::Json<BulkImport>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let content = match resolve_import_content(&body).await {
        Ok(content) if !content.is_empty() => content,
        Ok(_) => {
            return HttpResponse::BadRequest().json(serde_json::json!({"error": "empty content"}));
        }
        Err(error) => {
            return HttpResponse::BadRequest().json(serde_json::json!({"error": error}));
        }
    };
    let _mutation_guard = db::lock_source_mutation().await;
    let pool_for_import = pool.get_ref().clone();
    let import_result = match db_blocking(move || {
        db::bulk_import_domains_with_entries(&pool_for_import, "allowlist_domains", &content)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    let count = import_result.inserted;
    {
        let mut store = allowlist.write();
        merge_domain_store(&mut store, import_result.store);
    }
    HttpResponse::Ok().json(serde_json::json!({"imported": count}))
}

// --- Rewrites ---

async fn get_rewrites(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    let rewrites = match db_blocking(move || db::get_rewrites(&pool)).await {
        Ok(rewrites) => rewrites,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(rewrites)
}

async fn add_rewrite(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    rewrites: web::Data<Arc<RwLock<crate::lists::RewriteMap>>>,
    body: web::Json<RewriteAdd>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let Some(domain) = db::normalize_and_validate_domain(&body.domain) else {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "invalid domain name"}));
    };
    let ipv4 = body
        .ipv4
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ipv6 = body
        .ipv6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if ipv4.is_none() && ipv6.is_none() {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "at least one of ipv4 or ipv6 is required"}));
    }
    if let Some(ip) = ipv4.as_deref()
        && ip.parse::<Ipv4Addr>().is_err()
    {
        return HttpResponse::BadRequest().json(serde_json::json!({"error": "invalid ipv4"}));
    }
    if let Some(ip) = ipv6.as_deref()
        && ip.parse::<Ipv6Addr>().is_err()
    {
        return HttpResponse::BadRequest().json(serde_json::json!({"error": "invalid ipv6"}));
    }
    let pool = pool.get_ref().clone();
    let domain_for_db = domain.clone();
    let ipv4_for_db = ipv4.clone();
    let ipv6_for_db = ipv6.clone();
    let id = match db_blocking(move || {
        db::insert_rewrite_unique(
            &pool,
            &domain_for_db,
            ipv4_for_db.as_deref(),
            ipv6_for_db.as_deref(),
        )
    })
    .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            return HttpResponse::Conflict()
                .json(serde_json::json!({"error": "rewrite already exists for domain"}));
        }
        Err(error) => return error.into_response(),
    };
    rewrites
        .write()
        .insert(crate::config::RewriteRule { domain, ipv4, ipv6 });
    HttpResponse::Created().json(serde_json::json!({"id": id}))
}

async fn delete_rewrite(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    rewrites: web::Data<Arc<RwLock<crate::lists::RewriteMap>>>,
    path: web::Path<i64>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let id = path.into_inner();
    let pool = pool.get_ref().clone();
    let rewrite = match db_blocking(move || Ok(db::delete_rewrite_by_id(&pool, id))).await {
        Ok(rewrite) => rewrite,
        Err(error) => return error.into_response(),
    };
    match rewrite {
        Some(rewrite) => {
            rewrites.write().remove(&rewrite.domain);
            HttpResponse::Ok().json(serde_json::json!({"ok": true}))
        }
        None => HttpResponse::NotFound().json(serde_json::json!({"error": "not found"})),
    }
}

// --- Sources ---

#[derive(Debug, Deserialize)]
struct SourceAdd {
    url: String,
    list_type: Option<String>,
    update_interval_hours: Option<i64>,
}

async fn get_sources(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    let sources = match db_blocking(move || db::get_sources(&pool)).await {
        Ok(sources) => sources,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(sources)
}

async fn add_source(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    allowlist: web::Data<AllowlistStore>,
    body: web::Json<SourceAdd>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let url = body.url.trim().to_string();
    if !db::is_http_source_url(&url) {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "source URL must start with http:// or https://"}));
    }
    let list_type = body.list_type.as_deref().unwrap_or("blocklist");
    if !matches!(list_type, "blocklist" | "allowlist") {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "list_type must be blocklist or allowlist"}));
    }
    let interval = body.update_interval_hours.unwrap_or(24);
    if interval < 1 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "update_interval_hours must be >= 1"}));
    }
    let pool_for_add = pool.get_ref().clone();
    let url_for_add = url.clone();
    let list_type_for_add = list_type.to_string();
    let id = match db_blocking(move || {
        db::add_source(&pool_for_add, &url_for_add, &list_type_for_add, interval)
    })
    .await
    {
        Ok(id) => id,
        Err(error) => return error.into_response(),
    };

    let source = db::DbSource {
        id,
        url,
        list_type: list_type.to_string(),
        enabled: true,
        update_interval_hours: interval,
        last_updated: None,
        last_status: None,
    };
    let status = db::refresh_source(&pool, &source, Some(&blocklist), Some(&allowlist)).await;

    HttpResponse::Created().json(serde_json::json!({"id": id, "status": status}))
}

async fn delete_source(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    allowlist: web::Data<AllowlistStore>,
    path: web::Path<i64>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let id = path.into_inner();
    let _mutation_guard = db::lock_source_mutation().await;
    let pool_for_delete = pool.get_ref().clone();
    let result =
        match db_blocking(move || Ok(db::delete_source_with_cleanup(&pool_for_delete, id))).await {
            Ok(result) => result,
            Err(error) => return error.into_response(),
        };
    match result {
        Some((list_type, rebuilt)) => {
            if list_type == "allowlist" {
                allowlist.write().replace_with(rebuilt);
            } else {
                blocklist.write().replace_with(rebuilt);
            }
            HttpResponse::Ok().json(serde_json::json!({"ok": true}))
        }
        None => HttpResponse::NotFound().json(serde_json::json!({"error": "not found"})),
    }
}

async fn refresh_all_sources(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    allowlist: web::Data<AllowlistStore>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool_for_sources = pool.get_ref().clone();
    let sources = match db_blocking(move || db::get_sources(&pool_for_sources)).await {
        Ok(sources) => sources,
        Err(error) => return error.into_response(),
    };
    let mut results = Vec::new();
    for source in &sources {
        if !source.enabled {
            continue;
        }
        let status = db::refresh_source(&pool, source, Some(&blocklist), Some(&allowlist)).await;
        results.push(serde_json::json!({"id": source.id, "url": source.url, "status": status}));
    }
    HttpResponse::Ok().json(serde_json::json!({"refreshed": results.len(), "results": results}))
}

async fn refresh_one_source(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    blocklist: web::Data<BlocklistStore>,
    allowlist: web::Data<AllowlistStore>,
    path: web::Path<i64>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let id = path.into_inner();
    let pool_for_lookup = pool.get_ref().clone();
    let source = match db_blocking(move || Ok(db::get_source_by_id(&pool_for_lookup, id))).await {
        Ok(source) => source,
        Err(error) => return error.into_response(),
    };
    let Some(source) = source else {
        return HttpResponse::NotFound().json(serde_json::json!({"error": "not found"}));
    };
    let status = db::refresh_source(&pool, &source, Some(&blocklist), Some(&allowlist)).await;
    HttpResponse::Ok().json(serde_json::json!({
        "id": source.id,
        "url": source.url,
        "status": status
    }))
}

// --- Stats ---

async fn get_stats(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    query: web::Query<StatsQuery>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let limit = query.limit.unwrap_or(10);
    let pool = pool.get_ref().clone();
    let stats = match db_blocking(move || Ok(QueryLog::get_stats(&pool, limit))).await {
        Ok(stats) => stats,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(stats)
}

async fn get_query_trend(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    query_log: web::Data<QueryLog>,
    query: web::Query<TrendQuery>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let requested_days = query.days.unwrap_or(1);
    if !matches!(requested_days, 0 | 1 | 7 | 30) {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "days must be 0, 1, 7, or 30"}));
    }
    let end_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let retention_days = query_log.retention_days();
    let pool = pool.get_ref().clone();
    let trend = match db_blocking(move || {
        Ok(QueryLog::get_query_trend(
            &pool,
            end_unix,
            requested_days,
            retention_days,
        ))
    })
    .await
    {
        Ok(trend) => trend,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(trend)
}

async fn get_queries(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    query: web::Query<QueryLogQuery>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    let pool = pool.get_ref().clone();
    let queries = match db_blocking(move || Ok(QueryLog::get_queries(&pool, limit, offset))).await {
        Ok(queries) => queries,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(queries)
}

async fn clear_stats(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    if let Err(error) = db_blocking(move || {
        QueryLog::clear(&pool);
        Ok(())
    })
    .await
    {
        return error.into_response();
    }
    HttpResponse::Ok().json(serde_json::json!({"status": "cleared"}))
}

async fn live_queries(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    query_log: web::Data<QueryLog>,
) -> HttpResponse {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    let rx = query_log.subscribe();

    let stream = futures::stream::unfold(rx, |mut rx| async {
        match rx.recv().await {
            Ok(entry) => {
                let json = serde_json::to_string(&entry).unwrap_or_default();
                Some((
                    Ok::<_, actix_web::Error>(actix_web::web::Bytes::from(format!(
                        "data: {json}\n\n"
                    ))),
                    rx,
                ))
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                Some((Ok(actix_web::web::Bytes::from(": lagged\n\n")), rx))
            }
            Err(_) => None,
        }
    });

    HttpResponse::Ok()
        .insert_header(("Content-Type", "text/event-stream"))
        .insert_header(("Cache-Control", "no-cache"))
        .insert_header(("X-Accel-Buffering", "no"))
        .streaming(stream)
}

// --- Restart ---

async fn restart_server(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    activity_log: web::Data<ActivityLog>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    activity_log.info("restart", "Restart Server", "Server restart requested");
    tracing::info!("Restart requested via API, exiting in 1s...");
    schedule_restart("restart requested via API", Duration::from_secs(1));
    activity_log.warning(
        "restart",
        "Restart Server",
        "Server restarting in 1 second...",
    );
    HttpResponse::Ok().json(serde_json::json!({"status": "restarting"}))
}

// --- Auth ---

fn auth_cookie(
    session_value: String,
    max_age: i64,
    secure: bool,
) -> actix_web::cookie::Cookie<'static> {
    actix_web::cookie::Cookie::build(SESSION_COOKIE_NAME, session_value)
        .http_only(true)
        .secure(secure)
        .same_site(actix_web::cookie::SameSite::Strict)
        .path("/")
        .max_age(actix_web::cookie::time::Duration::seconds(max_age))
        .finish()
}

async fn login(
    pool: web::Data<DbPool>,
    auth: web::Data<Arc<AuthState>>,
    acl: web::Data<SharedAcl>,
    throttle: web::Data<LoginThrottle>,
    req: HttpRequest,
    body: web::Json<LoginPayload>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let Some(client_ip) = req.peer_addr().map(|addr| addr.ip()) else {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "missing client address"}));
    };
    let permit = match throttle.begin(client_ip) {
        Ok(permit) => permit,
        Err(retry_after) => {
            return HttpResponse::TooManyRequests()
                .insert_header(("Retry-After", retry_after.to_string()))
                .json(serde_json::json!({"error": "too many login attempts"}));
        }
    };
    let pool = pool.get_ref().clone();
    let auth_for_login = Arc::clone(&auth);
    let password = body.password.clone();
    let verified = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth_for_login.with_credential_lock(|| {
            db::get_password_hash(&pool).map(|hash| {
                AuthState::verify_password(&password, &hash)
                    .then(|| auth_for_login.create_session(SESSION_MAX_AGE_SECS))
            })
        })
    })
    .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::error!("login verification task failed: {e}");
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "failed to process login"}));
        }
    };
    let session = match verified {
        Some(Some(session)) => {
            throttle.record_success(client_ip);
            session
        }
        Some(None) => {
            throttle.record_failure(client_ip);
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({"error": "invalid password"}));
        }
        None => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({"error": "no admin password configured"}));
        }
    };
    HttpResponse::Ok()
        .cookie(auth_cookie(
            session,
            SESSION_MAX_AGE_SECS as i64,
            req.connection_info().scheme() == "https",
        ))
        .json(serde_json::json!({"authenticated": true}))
}

async fn logout(req: HttpRequest) -> impl Responder {
    HttpResponse::Ok()
        .cookie(auth_cookie(
            String::new(),
            0,
            req.connection_info().scheme() == "https",
        ))
        .json(serde_json::json!({"authenticated": false}))
}

async fn auth_check(auth: web::Data<Arc<AuthState>>, req: HttpRequest) -> impl Responder {
    let authed = req
        .cookie(SESSION_COOKIE_NAME)
        .map(|c| auth.validate_session(c.value()))
        .unwrap_or(false);
    HttpResponse::Ok().json(serde_json::json!({"authenticated": authed}))
}

async fn change_password(
    pool: web::Data<DbPool>,
    auth: web::Data<Arc<AuthState>>,
    acl: web::Data<SharedAcl>,
    req: HttpRequest,
    body: web::Json<ChangePasswordPayload>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    if body.new_password.len() < 6 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "new password must be at least 6 characters"}));
    }

    enum PasswordChange {
        Changed(String),
        Missing,
        Incorrect,
        Conflict,
        Failed(String),
    }

    let pool = pool.get_ref().clone();
    let current_password = body.current_password.clone();
    let new_password = body.new_password.clone();
    let auth_for_change = Arc::clone(&auth);
    let change = tokio::task::spawn_blocking(move || {
        auth_for_change.with_credential_lock(|| {
            let Some(current_hash) = db::get_password_hash(&pool) else {
                return PasswordChange::Missing;
            };
            if !AuthState::verify_password(&current_password, &current_hash) {
                return PasswordChange::Incorrect;
            }
            let new_hash = match AuthState::hash_password(&new_password) {
                Ok(hash) => hash,
                Err(error) => return PasswordChange::Failed(error.to_string()),
            };
            let new_secret = AuthState::generate_secret();
            match db::update_auth_credentials(
                &pool,
                &current_hash,
                &new_hash,
                &encode_secret(&new_secret),
            ) {
                Ok(true) => {
                    auth_for_change.replace_secret(new_secret);
                    PasswordChange::Changed(auth_for_change.create_session(SESSION_MAX_AGE_SECS))
                }
                Ok(false) => PasswordChange::Conflict,
                Err(error) => PasswordChange::Failed(error.to_string()),
            }
        })
    })
    .await;

    let session = match change {
        Ok(PasswordChange::Changed(session)) => session,
        Ok(PasswordChange::Missing) => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({"error": "no admin password configured"}));
        }
        Ok(PasswordChange::Incorrect) => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({"error": "current password is incorrect"}));
        }
        Ok(PasswordChange::Conflict) => {
            return HttpResponse::Conflict()
                .json(serde_json::json!({"error": "password changed concurrently"}));
        }
        Ok(PasswordChange::Failed(error)) => {
            tracing::error!("failed to persist password change: {error}");
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "failed to process password"}));
        }
        Err(error) => {
            tracing::error!("password change task failed: {error}");
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "failed to process password"}));
        }
    };

    HttpResponse::Ok()
        .cookie(auth_cookie(
            session,
            SESSION_MAX_AGE_SECS as i64,
            req.connection_info().scheme() == "https",
        ))
        .json(serde_json::json!({"status": "ok"}))
}

// --- Health ---

async fn health() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({"status": "ok"}))
}

/// GET /api/dns/concurrency — live DNS in-flight semaphore metrics.
async fn get_dns_concurrency(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    concurrency: web::Data<crate::handler::DnsConcurrency>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    HttpResponse::Ok().json(serde_json::json!({
        "max_in_flight": concurrency.max_in_flight(),
        "in_flight": concurrency.in_flight(),
        "available": concurrency.available_permits(),
        "rejected": concurrency.rejected_count(),
    }))
}

/// GET /api/dns/cache — live response cache metrics.
async fn get_dns_cache(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    forwarder: web::Data<Arc<RwLock<ParallelForwarder>>>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let stats = forwarder.read().cache().stats();
    HttpResponse::Ok().json(cache_stats_json(&stats))
}

/// POST /api/dns/cache/flush — drop every cached answer.
///
/// Cached answers are only ever as fresh as the upstreams that produced them: a
/// stale or filtered reply that arrived before the zone was corrected stays in
/// front of clients until its TTL runs out. Flushing forces the next query for
/// each name to ask upstream again.
async fn flush_dns_cache(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    forwarder: web::Data<Arc<RwLock<ParallelForwarder>>>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let flushed = forwarder.read().flush_cache();
    let stats = forwarder.read().cache().stats();
    HttpResponse::Ok().json(serde_json::json!({
        "flushed": flushed,
        "cache": cache_stats_json(&stats),
    }))
}

fn cache_stats_json(stats: &crate::cache::CacheStats) -> serde_json::Value {
    serde_json::json!({
        "entries": stats.entries,
        "hits": stats.hits,
        "misses": stats.misses,
        "insertions": stats.insertions,
        "evictions": stats.evictions,
        "uncacheable": stats.uncacheable,
        "hit_ratio_pct": stats.hit_ratio_pct(),
    })
}

// --- Update ---

/// GET /api/version — public, no ACL check.
async fn get_version() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "version": update::current_version(),
        "build": update::build_id(),
        "target": env!("TARGET_TRIPLE"),
        "dns_max_in_flight": crate::handler::DEFAULT_DNS_MAX_IN_FLIGHT,
        "adaptive_hedge_delay_ms": crate::forwarder::DEFAULT_HEDGE_DELAY_MS,
    }))
}

/// GET /api/update/check — ACL-protected.
async fn check_update(req: HttpRequest, acl: web::Data<SharedAcl>) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    match update::check_for_update().await {
        Ok(Some(info)) => HttpResponse::Ok().json(serde_json::json!({
            "update_available": true,
            "version": info.version,
            "notes": info.notes,
            "download_url": info.download_url,
            "current_version": info.current_version,
        })),
        Ok(None) => HttpResponse::Ok().json(serde_json::json!({
            "update_available": false,
            "current_version": update::current_version(),
        })),
        Err(e) => HttpResponse::BadGateway().json(serde_json::json!({
            "error": format!("{:#}", e),
        })),
    }
}

/// POST /api/update/apply — ACL-protected. Self-replaces binary, then exits.
async fn apply_update(req: HttpRequest, acl: web::Data<SharedAcl>) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    match tokio::task::spawn_blocking(update::apply_update).await {
        Ok(Ok(version)) => {
            let reason = format!("updated to {}", version);
            tracing::info!("Updated to {}, restarting in 1s...", version);
            schedule_restart(&reason, Duration::from_secs(1));
            HttpResponse::Ok().json(serde_json::json!({
                "status": "updated",
                "version": version,
                "restart_pending": true,
            }))
        }
        Ok(Err(e)) => HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("{:#}", e),
        })),
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("join error: {:#}", e),
        })),
    }
}

// --- Sync config (slave-side settings stored in DB) ---

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct SyncConfig {
    enabled: bool,
    master_url: String,
    password: String,
    interval_secs: u64,
}

async fn get_sync_config(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    let (enabled, master_url, password_set, interval_secs) = match db_blocking(move || {
        // Return config but never expose the stored password — just whether it is set.
        let master_url = db::get_setting(&pool, "sync_master").unwrap_or_default();
        let enabled: bool = db::get_setting(&pool, "sync_enabled")
            .map(|v| v == "true")
            .unwrap_or(false);
        let interval_secs: u64 = db::get_setting(&pool, "sync_interval_secs")
            .and_then(|v| v.parse().ok())
            .filter(|&secs| secs >= 1)
            .unwrap_or(30);
        let password_set = db::get_setting(&pool, "sync_password")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        Ok((enabled, master_url, password_set, interval_secs))
    })
    .await
    {
        Ok(result) => result,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(serde_json::json!({
        "enabled": enabled,
        "master_url": master_url,
        "password_set": password_set,
        "interval_secs": interval_secs,
    }))
}

async fn put_sync_config(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    body: web::Json<SyncConfig>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    if body.interval_secs < 1 {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "interval_secs must be >= 1"}));
    }
    let pool = pool.get_ref().clone();
    let enabled = body.enabled;
    let master_url = body.master_url.trim().to_string();
    let interval_secs = body.interval_secs.to_string();
    let password = body.password.clone();
    if let Err(error) = db_blocking(move || {
        db::set_setting(
            &pool,
            "sync_enabled",
            if enabled { "true" } else { "false" },
        )?;
        db::set_setting(&pool, "sync_master", &master_url)?;
        db::set_setting(&pool, "sync_interval_secs", &interval_secs)?;
        // Only update password if a non-empty value was sent (empty = keep existing).
        if !password.is_empty() {
            db::set_setting(&pool, "sync_password", &password)?;
        }
        Ok(())
    })
    .await
    {
        return error.into_response();
    }
    HttpResponse::Ok().json(serde_json::json!({"ok": true, "restart_required": true}))
}

// --- Sync (master-side endpoints) ---

async fn sync_manifest(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let pool = pool.get_ref().clone();
    let hashes = match db_blocking(move || db::sync_manifest(&pool)).await {
        Ok(hashes) => hashes,
        Err(error) => return error.into_response(),
    };
    HttpResponse::Ok().json(serde_json::json!({"hashes": hashes}))
}

async fn sync_snapshot(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    path: web::Path<String>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let category = path.into_inner();
    let pool = pool.get_ref().clone();
    let category_for_db = category.clone();
    let snapshot = match db_blocking(move || db::sync_snapshot(&pool, &category_for_db)).await {
        Ok(snapshot) => snapshot,
        Err(error) => return error.into_response(),
    };
    match snapshot {
        Some(data) => HttpResponse::Ok().json(data),
        None => HttpResponse::NotFound()
            .json(serde_json::json!({"error": format!("unknown category: {}", category)})),
    }
}

async fn get_sync_status(
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    state: web::Data<SharedSyncState>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }
    let s = state.lock().clone();
    HttpResponse::Ok().json(s)
}

#[derive(Debug, Deserialize)]
struct SyncVerifyPayload {
    master_url: String,
    password: Option<String>,
}

async fn verify_sync_connection(
    pool: web::Data<DbPool>,
    req: HttpRequest,
    acl: web::Data<SharedAcl>,
    body: web::Json<SyncVerifyPayload>,
) -> impl Responder {
    if !check_acl(&req, &acl) {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "access denied"}));
    }

    let master_url = body.master_url.trim_end_matches('/').to_string();

    // Resolve password: use provided value or fall back to saved sync_password.
    let pw = match &body.password {
        Some(p) if !p.is_empty() => p.clone(),
        _ => {
            let pool = pool.get_ref().clone();
            match db_blocking(move || Ok(db::get_setting(&pool, "sync_password"))).await {
                Ok(Some(saved)) if !saved.is_empty() => saved,
                Ok(_) => {
                    return HttpResponse::Ok()
                        .json(serde_json::json!({"ok": false, "error": "No password provided"}));
                }
                Err(error) => return error.into_response(),
            }
        }
    };

    let login_url = format!("{}/api/auth/login", master_url);
    let result = api_http_client()
        .post(&login_url)
        .json(&serde_json::json!({"password": pw}))
        .send()
        .await;

    match result {
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(json) if json.get("authenticated") == Some(&serde_json::Value::Bool(true)) => {
                HttpResponse::Ok().json(serde_json::json!({"ok": true}))
            }
            Ok(_) => HttpResponse::Ok()
                .json(serde_json::json!({"ok": false, "error": "Authentication failed"})),
            Err(e) => {
                HttpResponse::Ok().json(serde_json::json!({"ok": false, "error": e.to_string()}))
            }
        },
        Ok(resp) => {
            let status = resp.status().as_u16();
            HttpResponse::Ok().json(
                serde_json::json!({"ok": false, "error": format!("HTTP {status}")}
                ),
            )
        }
        Err(e) => HttpResponse::Ok().json(serde_json::json!({"ok": false, "error": e.to_string()})),
    }
}

/// Configure all API routes.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api")
            .route("/health", web::get().to(health))
            .route("/version", web::get().to(get_version))
            .route("/dns/concurrency", web::get().to(get_dns_concurrency))
            .route("/dns/cache", web::get().to(get_dns_cache))
            .route("/dns/cache/flush", web::post().to(flush_dns_cache))
            .route("/auth/check", web::get().to(auth_check))
            .route("/auth/login", web::post().to(login))
            .route("/auth/logout", web::post().to(logout))
            .route("/auth/password", web::put().to(change_password))
            .route("/update/check", web::get().to(check_update))
            .route("/update/apply", web::post().to(apply_update))
            .route("/settings", web::get().to(get_settings))
            .route("/settings", web::put().to(update_setting))
            .route("/upstreams", web::get().to(get_upstreams))
            .route("/upstreams", web::post().to(add_upstream))
            .route("/upstreams/{id}", web::delete().to(delete_upstream))
            .route("/blocklist", web::get().to(get_blocklist))
            .route("/blocklist", web::post().to(add_blocklist_domain))
            .route("/blocklist/{id}", web::delete().to(delete_blocklist_domain))
            .route("/blocklist/import", web::post().to(bulk_import_blocklist))
            .route("/allowlist", web::get().to(get_allowlist))
            .route("/allowlist", web::post().to(add_allowlist_domain))
            .route("/allowlist/{id}", web::delete().to(delete_allowlist_domain))
            .route("/allowlist/import", web::post().to(bulk_import_allowlist))
            .route("/rewrites", web::get().to(get_rewrites))
            .route("/rewrites", web::post().to(add_rewrite))
            .route("/rewrites/{id}", web::delete().to(delete_rewrite))
            .route("/sources", web::get().to(get_sources))
            .route("/sources", web::post().to(add_source))
            .route("/sources/{id}/refresh", web::post().to(refresh_one_source))
            .route("/sources/{id}", web::delete().to(delete_source))
            .route("/sources/refresh", web::post().to(refresh_all_sources))
            .route("/stats", web::get().to(get_stats))
            .route("/stats/trend", web::get().to(get_query_trend))
            .route("/stats/queries", web::get().to(get_queries))
            .route("/stats", web::delete().to(clear_stats))
            .route("/stats/live", web::get().to(live_queries))
            .route("/restart", web::post().to(restart_server))
            .route("/sync/manifest", web::get().to(sync_manifest))
            .route("/sync/snapshot/{category}", web::get().to(sync_snapshot))
            .route("/sync/config", web::get().to(get_sync_config))
            .route("/sync/config", web::put().to(put_sync_config))
            .route("/sync/status", web::get().to(get_sync_status))
            .route("/sync/verify", web::post().to(verify_sync_connection))
            .route("/acme/request", web::post().to(request_certificate))
            .route("/acme/renew", web::post().to(renew_certificate))
            .route("/acme/status", web::get().to(certificate_status))
            .route("/activity/stream", web::get().to(activity_stream))
            .route(
                "/cloudflare/test",
                web::post().to(test_cloudflare_connection),
            ),
    );
}

#[cfg(test)]
mod tests {
    use super::{DomainAdd, add_blocklist_domain, auth_cookie, login};
    use crate::acl::Acl;
    use crate::auth::{AuthState, LoginThrottle};
    use crate::lists::{BlocklistStore, DomainStore};
    use actix_web::Responder;
    use parking_lot::RwLock;
    use std::sync::Arc;

    #[test]
    fn auth_cookie_security_tracks_request_transport() {
        assert!(
            auth_cookie("session".into(), 60, true)
                .secure()
                .unwrap_or(false)
        );
        assert!(
            !auth_cookie("session".into(), 60, false)
                .secure()
                .unwrap_or(false)
        );
    }

    #[actix_web::test]
    async fn manual_list_mutation_waits_for_source_snapshot_install() {
        let db_path = std::env::temp_dir().join(format!(
            "rb-list-mutation-lock-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pool = crate::db::create_pool(&db_path).unwrap();
        let acl = Arc::new(RwLock::new(Acl::default()));
        let blocklist = BlocklistStore(Arc::new(RwLock::new(DomainStore::default())));
        let request = actix_web::test::TestRequest::post()
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .to_http_request();
        let guard = crate::db::lock_source_mutation().await;
        let mutation = add_blocklist_domain(
            actix_web::web::Data::new(pool.clone()),
            request,
            actix_web::web::Data::new(acl),
            actix_web::web::Data::new(blocklist.clone()),
            actix_web::web::Json(DomainAdd {
                domain: "during-refresh.example".to_string(),
            }),
        );
        tokio::pin!(mutation);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), mutation.as_mut())
                .await
                .is_err()
        );
        assert_eq!(
            crate::db::count_domains(&pool, "blocklist_domains").unwrap(),
            0
        );
        assert!(!blocklist.read().matches("during-refresh.example"));

        drop(guard);
        let responder = mutation.await;
        let response =
            responder.respond_to(&actix_web::test::TestRequest::default().to_http_request());
        assert_eq!(response.status(), actix_web::http::StatusCode::CREATED);
        assert_eq!(
            crate::db::count_domains(&pool, "blocklist_domains").unwrap(),
            1
        );
        assert!(blocklist.read().matches("during-refresh.example"));

        drop(pool);
        let _ = std::fs::remove_file(db_path);
    }

    #[actix_web::test]
    async fn login_rejects_client_outside_acl_before_password_work() {
        let db_path = std::env::temp_dir().join(format!(
            "rb-login-acl-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pool = crate::db::create_pool(&db_path).unwrap();
        crate::db::seed_defaults(&pool).unwrap();
        let acl = Arc::new(RwLock::new(Acl::parse("127.0.0.0/8").unwrap()));
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(actix_web::web::Data::new(pool.clone()))
                .app_data(actix_web::web::Data::new(Arc::new(AuthState::new())))
                .app_data(actix_web::web::Data::new(acl))
                .app_data(actix_web::web::Data::new(LoginThrottle::new()))
                .route("/api/auth/login", actix_web::web::post().to(login)),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri("/api/auth/login")
            .peer_addr("192.0.2.10:12345".parse().unwrap())
            .set_json(serde_json::json!({"password": "unused"}))
            .to_request();

        let response = actix_web::test::call_service(&app, request).await;
        assert_eq!(response.status(), actix_web::http::StatusCode::FORBIDDEN);

        drop(app);
        drop(pool);
        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn settings_allowlist_blocks_auth_secrets_and_unknown_keys() {
        assert!(super::is_allowed_setting_key("block_response_mode"));
        assert!(super::is_allowed_setting_key("cloudflare_api_token"));
        assert!(!super::is_allowed_setting_key("admin_password_hash"));
        assert!(!super::is_allowed_setting_key("session_secret"));
        assert!(!super::is_allowed_setting_key("sync_password"));
        assert!(!super::is_allowed_setting_key("arbitrary_key"));
    }

    #[actix_web::test]
    async fn update_setting_rejects_disallowed_key_and_masked_token() {
        let db_path = std::env::temp_dir().join(format!(
            "rb-setting-allowlist-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pool = crate::db::create_pool(&db_path).unwrap();
        crate::db::seed_defaults(&pool).unwrap();
        crate::db::set_setting(&pool, "admin_password_hash", "orig-hash").unwrap();
        crate::db::set_setting(&pool, "cloudflare_api_token", "real-token").unwrap();

        let acl = Arc::new(RwLock::new(Acl::default()));
        let forwarder = Arc::new(RwLock::new(
            crate::forwarder::ParallelForwarder::new(&[], 5).unwrap(),
        ));
        let query_log = crate::stats::QueryLog::new(
            pool.clone(),
            Arc::new(std::sync::atomic::AtomicU64::new(30)),
        )
        .0;
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(actix_web::web::Data::new(pool.clone()))
                .app_data(actix_web::web::Data::new(acl))
                .app_data(actix_web::web::Data::new(
                    crate::activity::ActivityLog::new(),
                ))
                .app_data(actix_web::web::Data::new(Arc::new(RwLock::new(
                    std::net::Ipv4Addr::UNSPECIFIED,
                ))))
                .app_data(actix_web::web::Data::new(Arc::new(RwLock::new(
                    std::net::Ipv6Addr::UNSPECIFIED,
                ))))
                .app_data(actix_web::web::Data::new(Arc::new(RwLock::new(
                    crate::handler::BlockResponseMode::NxDomain,
                ))))
                .app_data(actix_web::web::Data::new(forwarder))
                .app_data(actix_web::web::Data::from(query_log))
                .route(
                    "/api/settings",
                    actix_web::web::put().to(super::update_setting),
                ),
        )
        .await;

        let req1 = actix_web::test::TestRequest::put()
            .uri("/api/settings")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"key": "admin_password_hash", "value": "hijacked"}))
            .to_request();
        let resp1 = actix_web::test::call_service(&app, req1).await;
        assert_eq!(resp1.status(), actix_web::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            crate::db::get_setting(&pool, "admin_password_hash").as_deref(),
            Some("orig-hash")
        );

        let req2 = actix_web::test::TestRequest::put()
            .uri("/api/settings")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"key": "cloudflare_api_token", "value": "***masked***"}))
            .to_request();
        let resp2 = actix_web::test::call_service(&app, req2).await;
        assert_eq!(resp2.status(), actix_web::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            crate::db::get_setting(&pool, "cloudflare_api_token").as_deref(),
            Some("real-token")
        );

        drop(app);
        drop(pool);
        let _ = std::fs::remove_file(db_path);
    }

    #[actix_web::test]
    async fn change_password_enforces_acl() {
        let db_path = std::env::temp_dir().join(format!(
            "rb-pw-acl-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pool = crate::db::create_pool(&db_path).unwrap();
        let acl = Arc::new(RwLock::new(Acl::parse("127.0.0.0/8").unwrap()));
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(actix_web::web::Data::new(pool.clone()))
                .app_data(actix_web::web::Data::new(Arc::new(AuthState::new())))
                .app_data(actix_web::web::Data::new(acl))
                .route(
                    "/api/auth/password",
                    actix_web::web::put().to(super::change_password),
                ),
        )
        .await;
        let req = actix_web::test::TestRequest::put()
            .uri("/api/auth/password")
            .peer_addr("192.0.2.10:12345".parse().unwrap())
            .set_json(serde_json::json!({"current_password": "old", "new_password": "newpassword"}))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status(), actix_web::http::StatusCode::FORBIDDEN);

        drop(app);
        drop(pool);
        let _ = std::fs::remove_file(db_path);
    }

    #[actix_web::test]
    async fn api_validation_rejects_bad_inputs_and_duplicate_rewrites() {
        let db_path = std::env::temp_dir().join(format!(
            "rb-api-validation-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pool = crate::db::create_pool(&db_path).unwrap();
        crate::db::seed_defaults(&pool).unwrap();
        let acl = Arc::new(RwLock::new(Acl::default()));
        let blocklist = BlocklistStore(Arc::new(RwLock::new(DomainStore::default())));
        let allowlist = crate::lists::AllowlistStore(Arc::new(RwLock::new(DomainStore::default())));
        let rewrites = Arc::new(RwLock::new(crate::lists::RewriteMap::default()));
        let forwarder = Arc::new(RwLock::new(
            crate::forwarder::ParallelForwarder::new(&[], 5).unwrap(),
        ));
        let query_log = crate::stats::QueryLog::new(
            pool.clone(),
            Arc::new(std::sync::atomic::AtomicU64::new(30)),
        )
        .0;
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(actix_web::web::Data::new(pool.clone()))
                .app_data(actix_web::web::Data::new(acl))
                .app_data(actix_web::web::Data::new(blocklist))
                .app_data(actix_web::web::Data::new(allowlist))
                .app_data(actix_web::web::Data::new(rewrites.clone()))
                .app_data(actix_web::web::Data::new(forwarder))
                .app_data(actix_web::web::Data::new(
                    crate::activity::ActivityLog::new(),
                ))
                .app_data(actix_web::web::Data::new(Arc::new(RwLock::new(
                    std::net::Ipv4Addr::UNSPECIFIED,
                ))))
                .app_data(actix_web::web::Data::new(Arc::new(RwLock::new(
                    std::net::Ipv6Addr::UNSPECIFIED,
                ))))
                .app_data(actix_web::web::Data::new(Arc::new(RwLock::new(
                    crate::handler::BlockResponseMode::NxDomain,
                ))))
                .app_data(actix_web::web::Data::from(query_log))
                .route(
                    "/api/settings",
                    actix_web::web::put().to(super::update_setting),
                )
                .route(
                    "/api/upstreams",
                    actix_web::web::post().to(super::add_upstream),
                )
                .route(
                    "/api/rewrites",
                    actix_web::web::post().to(super::add_rewrite),
                )
                .route(
                    "/api/blocklist",
                    actix_web::web::post().to(super::add_blocklist_domain),
                )
                .route("/api/sources", actix_web::web::post().to(super::add_source)),
        )
        .await;

        let bad_upstream = actix_web::test::TestRequest::post()
            .uri("/api/upstreams")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"address": "not-an-ip", "port": 53}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, bad_upstream)
                .await
                .status(),
            actix_web::http::StatusCode::BAD_REQUEST
        );

        let bad_timeout = actix_web::test::TestRequest::put()
            .uri("/api/settings")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"key": "upstream_timeout_secs", "value": "0"}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, bad_timeout)
                .await
                .status(),
            actix_web::http::StatusCode::BAD_REQUEST
        );

        let bad_domain = actix_web::test::TestRequest::post()
            .uri("/api/blocklist")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"domain": "bad domain"}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, bad_domain)
                .await
                .status(),
            actix_web::http::StatusCode::BAD_REQUEST
        );

        let bad_source = actix_web::test::TestRequest::post()
            .uri("/api/sources")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"url": "/etc/passwd", "list_type": "blocklist"}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, bad_source)
                .await
                .status(),
            actix_web::http::StatusCode::BAD_REQUEST
        );

        let bad_source_type = actix_web::test::TestRequest::post()
            .uri("/api/sources")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"url": "http://127.0.0.1:1/list", "list_type": "other"}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, bad_source_type)
                .await
                .status(),
            actix_web::http::StatusCode::BAD_REQUEST
        );

        let ok_rewrite = actix_web::test::TestRequest::post()
            .uri("/api/rewrites")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"domain": "dup.example.com", "ipv4": "192.0.2.1"}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, ok_rewrite)
                .await
                .status(),
            actix_web::http::StatusCode::CREATED
        );

        let dup_rewrite = actix_web::test::TestRequest::post()
            .uri("/api/rewrites")
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .set_json(serde_json::json!({"domain": "dup.example.com", "ipv4": "192.0.2.2"}))
            .to_request();
        assert_eq!(
            actix_web::test::call_service(&app, dup_rewrite)
                .await
                .status(),
            actix_web::http::StatusCode::CONFLICT
        );
        assert_eq!(
            rewrites
                .read()
                .lookup("dup.example.com")
                .and_then(|r| r.ipv4),
            Some("192.0.2.1".parse().unwrap())
        );

        drop(app);
        drop(pool);
        let _ = std::fs::remove_file(db_path);
    }
}
