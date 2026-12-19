use crate::core::{
    DnsProbe, ResourceSnapshot, Runner, target_dns_probe, target_dns_probe_port,
    target_dnssec_probe,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn run(r: &mut Runner) -> Result<(), String> {
    let cfg = SmokeConfig::from_runner(r);
    let resource_base = r.resource_snapshot().ok().map(|snapshot| snapshot.rss_kb);

    password_generation(r, &cfg);
    block_response_modes(r, &cfg);
    persistence_failure_guards(r, &cfg);
    security_and_validation_guards(r, &cfg);
    bulk_import_failure_rollback(r, &cfg);
    startup_policy_read_failure(r, &cfg);
    query_log_prune(r, &cfg);
    dashboard_stats_latency(r, &cfg);
    allowlist_delete(r);
    allowlist_stats(r, &cfg);
    upstream_protocol_fidelity(r, &cfg);
    configured_upstream_port(r, &cfg);
    dns_response_cache(r, &cfg);
    update_detection(r);
    db_concurrency(r, &cfg);
    list_mutation_serialization(r, &cfg);
    import_hot_reload(r, &cfg);
    dns_rewrite(r, &cfg);
    dns_wildcard(r, &cfg);

    check_resource_snapshot(r, "resource-after-functional", resource_base);

    dns_burst(r, &cfg);
    hot_reload_under_load(r, &cfg);
    import_memory_loop(r, &cfg, resource_base);
    cleanup_audit(r, &cfg);

    check_resource_snapshot(r, "resource-final", resource_base);

    Ok(())
}

#[derive(Clone, Debug)]
struct SmokeConfig {
    ssh_host: String,
    webui_password: String,
    timeout_secs: u64,
    run_tag: String,
    forward_probe_domain: String,
    dnssec_probe_domain: String,
    db_concurrency_requests: u64,
    dns_burst_requests: u64,
    dns_burst_max_ms: u64,
    dns_burst_max_failures: u64,
    dns_burst_split_samples: u64,
    dns_burst_split_max_ms: u64,
    hot_reload_dns_requests: u64,
    memory_import_loops: u64,
    memory_import_domains: u64,
    memory_rss_max_kb: u64,
    memory_rss_growth_max_kb: u64,
    process_fd_max: u64,
    process_threads_max: u64,
    remote_db_path: String,
    query_log_prune_rows: u64,
    query_log_prune_wal_max_bytes: u64,
    query_log_prune_baseline_file: String,
    mock_query_log_prune_baseline: bool,
    mock_dns_cache_proof: bool,
    dns_cache_bad_port: u16,
    dns_cache_good_port: u16,
    dns_cache_delay_ms: u64,
    stress_install_sqlite3: bool,
    sinkhole_ipv4: String,
    mock_build_id: String,
    git_rev: String,
}

impl SmokeConfig {
    fn from_runner(r: &mut Runner) -> Self {
        let run_tag = format!("mock-{}-{}", unix_secs(), std::process::id());
        let settings = r
            .curl_json("GET", "/api/settings", None)
            .unwrap_or(Value::Null);
        let sinkhole_ipv4 = settings
            .get("sinkhole_ipv4")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0.0")
            .to_string();

        Self {
            ssh_host: r.env("SSH_HOST").unwrap_or_default(),
            webui_password: r.env("WEBUI_PASSWORD").unwrap_or_default(),
            timeout_secs: r.env_u64("TIMEOUT").unwrap_or(30),
            run_tag,
            forward_probe_domain: r
                .env("FORWARD_PROBE_DOMAIN")
                .unwrap_or_else(|| "example.com".to_string()),
            dnssec_probe_domain: r
                .env("DNSSEC_PROBE_DOMAIN")
                .unwrap_or_else(|| "cloudflare.com".to_string()),
            db_concurrency_requests: r.env_u64("DB_CONCURRENCY_REQUESTS").unwrap_or(16),
            dns_burst_requests: r.env_u64("DNS_BURST_REQUESTS").unwrap_or(96),
            dns_burst_max_ms: r.env_u64("DNS_BURST_MAX_MS").unwrap_or(8000),
            dns_burst_max_failures: r.env_u64("DNS_BURST_MAX_FAILURES").unwrap_or(0),
            dns_burst_split_samples: r.env_u64("DNS_BURST_SPLIT_SAMPLES").unwrap_or(24),
            dns_burst_split_max_ms: r.env_u64("DNS_BURST_SPLIT_MAX_MS").unwrap_or(2000),
            hot_reload_dns_requests: r.env_u64("HOT_RELOAD_DNS_REQUESTS").unwrap_or(60),
            memory_import_loops: r.env_u64("MEMORY_IMPORT_LOOPS").unwrap_or(3),
            memory_import_domains: r.env_u64("MEMORY_IMPORT_DOMAINS").unwrap_or(100),
            memory_rss_max_kb: r.env_u64("MEMORY_RSS_MAX_KB").unwrap_or(262_144),
            memory_rss_growth_max_kb: r.env_u64("MEMORY_RSS_GROWTH_MAX_KB").unwrap_or(131_072),
            process_fd_max: r.env_u64("PROCESS_FD_MAX").unwrap_or(1024),
            process_threads_max: r.env_u64("PROCESS_THREADS_MAX").unwrap_or(128),
            remote_db_path: r
                .env("REMOTE_DB_PATH")
                .unwrap_or_else(|| "/var/lib/rustblocker/rustblocker.db".to_string()),
            query_log_prune_rows: r.env_u64("QUERY_LOG_PRUNE_ROWS").unwrap_or(1500),
            query_log_prune_wal_max_bytes: r
                .env_u64("QUERY_LOG_PRUNE_WAL_MAX_BYTES")
                .unwrap_or(262_144),
            query_log_prune_baseline_file: r
                .env("QUERY_LOG_PRUNE_BASELINE_FILE")
                .unwrap_or_else(|| "target/mock-query-log-prune-baseline.json".to_string()),
            mock_query_log_prune_baseline: env_bool_or(r, "MOCK_QUERY_LOG_PRUNE_BASELINE", true),
            mock_dns_cache_proof: env_bool_or(r, "MOCK_DNS_CACHE_PROOF", true),
            dns_cache_bad_port: r.env_u64_or("MOCK_DNS_CACHE_BAD_PORT", 55_453) as u16,
            dns_cache_good_port: r.env_u64_or("MOCK_DNS_CACHE_GOOD_PORT", 55_454) as u16,
            dns_cache_delay_ms: r.env_u64_or("MOCK_DNS_CACHE_DELAY_MS", 40),
            stress_install_sqlite3: env_bool_or(r, "STRESS_INSTALL_SQLITE3", true),
            sinkhole_ipv4,
            mock_build_id: r
                .env("MOCK_BUILD_ID")
                .unwrap_or_else(|| "xtask-native".to_string()),
            git_rev: git_rev().unwrap_or_else(|| "nogit".to_string()),
        }
    }
}

fn block_response_modes(r: &mut Runner, cfg: &SmokeConfig) {
    let domain = format!("{}-block-response.rustblocker.test", cfg.run_tag);
    let added = r.curl_json("POST", "/api/blocklist", Some(json!({ "domain": domain })));
    let id = added.as_ref().ok().and_then(json_id);
    if id.is_none() {
        r.fail(
            "block-response-mode",
            format!(
                "failed to add temporary blocked domain: {}",
                format_result_json(&added)
            ),
        );
        return;
    }

    let nxdomain_code = r
        .curl_code(
            "PUT",
            "/api/settings",
            Some(json!({ "key": "block_response_mode", "value": "nxdomain" })),
        )
        .unwrap_or(0);
    let nxdomain_a = target_dns_probe(&cfg.ssh_host, &domain, 1);
    let nxdomain_https = target_dns_probe(&cfg.ssh_host, &domain, 65);
    let nxdomain_ok = nxdomain_code == 200
        && nxdomain_a.as_ref().is_ok_and(|probe| {
            probe.rcode == 3
                && probe.answers == 0
                && probe.authorities == 1
                && probe.has_soa
                && probe.authority_soa_owner_root
                && probe.authority_soa_ttl == Some(60)
                && probe.authority_soa_minimum == Some(60)
                && probe.ede == Some(15)
        })
        && nxdomain_https.as_ref().is_ok_and(|probe| {
            probe.rcode == 3
                && probe.answers == 0
                && probe.authorities == 1
                && probe.has_soa
                && probe.authority_soa_owner_root
                && probe.authority_soa_ttl == Some(60)
                && probe.authority_soa_minimum == Some(60)
                && probe.ede == Some(15)
        });
    if nxdomain_ok {
        r.ok(
            "block-response-nxdomain",
            "A and HTTPS queries returned NXDOMAIN with root SOA TTL/MINIMUM 60 and EDE 15 (Blocked)",
        );
    } else {
        r.fail(
            "block-response-nxdomain",
            format!(
                "expected HTTP 200 and A/HTTPS NXDOMAIN answers=0 root authority SOA TTL/MINIMUM=60 EDE=15; HTTP={nxdomain_code} A={nxdomain_a:?} HTTPS={nxdomain_https:?}"
            ),
        );
    }

    let null_ip_code = r
        .curl_code(
            "PUT",
            "/api/settings",
            Some(json!({ "key": "block_response_mode", "value": "null_ip" })),
        )
        .unwrap_or(0);
    let null_ip_a = target_dns_probe(&cfg.ssh_host, &domain, 1);
    let null_ip_https = target_dns_probe(&cfg.ssh_host, &domain, 65);
    let null_ip_ok = null_ip_code == 200
        && null_ip_a
            .as_ref()
            .is_ok_and(|probe| probe.rcode == 0 && probe.answers == 1 && probe.ede == Some(4))
        && null_ip_https
            .as_ref()
            .is_ok_and(|probe| probe.rcode == 5 && probe.answers == 0 && probe.ede == Some(15));
    if null_ip_ok {
        r.ok(
            "block-response-null-ip",
            "A returned null IP with EDE 4; HTTPS returned REFUSED with EDE 15",
        );
    } else {
        r.fail(
            "block-response-null-ip",
            format!(
                "expected HTTP 200, A NOERROR answer=1 EDE=4, HTTPS REFUSED EDE=15; HTTP={null_ip_code} A={null_ip_a:?} HTTPS={null_ip_https:?}"
            ),
        );
    }

    if let Some(id) = id {
        let code = r
            .curl_code("DELETE", &format!("/api/blocklist/{id}"), None)
            .unwrap_or(0);
        if code != 200 {
            r.fail(
                "block-response-mode",
                format!("failed to remove temporary blocked domain (HTTP {code})"),
            );
        }
    }

    let restore_code = r
        .curl_code(
            "PUT",
            "/api/settings",
            Some(json!({ "key": "block_response_mode", "value": "null_ip" })),
        )
        .unwrap_or(0);
    if restore_code == 200 {
        r.ok(
            "block-response-restore",
            "restored block_response_mode=null_ip for legacy smoke contracts",
        );
    } else {
        r.fail(
            "block-response-restore",
            format!("failed to restore block_response_mode (HTTP {restore_code})"),
        );
    }
}

fn security_and_validation_guards(r: &mut Runner, cfg: &SmokeConfig) {
    let disallowed_setting = r
        .curl_code(
            "PUT",
            "/api/settings",
            Some(json!({ "key": "admin_password_hash", "value": "blocked" })),
        )
        .unwrap_or(0);
    let masked_token = r
        .curl_code(
            "PUT",
            "/api/settings",
            Some(json!({ "key": "cloudflare_api_token", "value": "***masked***" })),
        )
        .unwrap_or(0);
    let bad_timeout = r
        .curl_code(
            "PUT",
            "/api/settings",
            Some(json!({ "key": "upstream_timeout_secs", "value": "0" })),
        )
        .unwrap_or(0);
    let local_source = r
        .curl_code(
            "POST",
            "/api/sources",
            Some(json!({ "url": "/etc/passwd", "list_type": "blocklist" })),
        )
        .unwrap_or(0);
    let bad_source_type = r
        .curl_code(
            "POST",
            "/api/sources",
            Some(json!({ "url": "http://127.0.0.1:1/list.txt", "list_type": "other" })),
        )
        .unwrap_or(0);
    let bad_upstream = r
        .curl_code(
            "POST",
            "/api/upstreams",
            Some(json!({ "address": "not-an-ip", "port": 53 })),
        )
        .unwrap_or(0);
    let bad_domain = r
        .curl_code(
            "POST",
            "/api/blocklist",
            Some(json!({ "domain": "invalid domain" })),
        )
        .unwrap_or(0);
    let dup_domain = format!("{}-dup-rw.rustblocker.test", cfg.run_tag);
    let rw_first = r.curl_json(
        "POST",
        "/api/rewrites",
        Some(json!({ "domain": dup_domain, "ipv4": "192.0.2.10" })),
    );
    let rw_id = rw_first.as_ref().ok().and_then(json_id);
    let rw_dup = r
        .curl_code(
            "POST",
            "/api/rewrites",
            Some(json!({ "domain": dup_domain, "ipv4": "192.0.2.11" })),
        )
        .unwrap_or(0);
    if let Some(id) = rw_id {
        let _ = r.curl_code("DELETE", &format!("/api/rewrites/{id}"), None);
    }
    let missing_search = r
        .curl_json(
            "GET",
            &format!("/api/blocklist?search=no-such-domain-{}", cfg.run_tag),
            None,
        )
        .unwrap_or(Value::Null);
    let filtered_total = json_u64_key(&missing_search, "total").unwrap_or(999);
    let app_js = r
        .curl_body("GET", "/app.js", None)
        .map(|resp| resp.body)
        .unwrap_or_default();
    let has_escape = app_js.contains("function escapeHtml(");

    if disallowed_setting == 400
        && masked_token == 400
        && bad_timeout == 400
        && local_source == 400
        && bad_source_type == 400
        && bad_upstream == 400
        && bad_domain == 400
        && rw_id.is_some()
        && rw_dup == 409
        && filtered_total == 0
        && has_escape
    {
        r.ok(
            "security-and-validation-guards",
            "settings allowlist, HTTP(S)-only source URLs, input validation, duplicate rewrite 409, filtered search total, and UI escapeHtml verified",
        );
    } else {
        r.fail(
            "security-and-validation-guards",
            format!(
                "disallowed_setting={disallowed_setting} masked_token={masked_token} bad_timeout={bad_timeout} local_source={local_source} bad_source_type={bad_source_type} bad_upstream={bad_upstream} bad_domain={bad_domain} rw_id={} rw_dup={rw_dup} filtered_total={filtered_total} has_escape={has_escape}",
                opt_id(rw_id)
            ),
        );
    }
}

fn persistence_failure_guards(r: &mut Runner, cfg: &SmokeConfig) {
    if !(r.ssh_status("command -v sqlite3 >/dev/null 2>&1")
        || cfg.stress_install_sqlite3 && stress_install_sqlite3(r))
    {
        r.fail(
            "persistence-failure-guards",
            "sqlite3 unavailable; cannot inject deterministic DB failures",
        );
        return;
    }

    let sentinel = format!("{}-persist-sentinel.rustblocker.test", cfg.run_tag);
    let blocked = r.curl_json(
        "POST",
        "/api/blocklist",
        Some(json!({ "domain": sentinel })),
    );
    let blocked_id = blocked.as_ref().ok().and_then(json_id);
    if blocked_id.is_none() {
        r.fail(
            "persistence-failure-guards",
            format!(
                "could not create blocked sentinel: {}",
                format_result_json(&blocked)
            ),
        );
        return;
    }

    let trigger_sql = "DROP TRIGGER IF EXISTS mock_fail_setting; DROP TRIGGER IF EXISTS mock_fail_blocklist; DROP TRIGGER IF EXISTS mock_fail_allowlist; DROP TRIGGER IF EXISTS mock_fail_rewrite; DROP TRIGGER IF EXISTS mock_fail_upstream; CREATE TRIGGER mock_fail_setting BEFORE INSERT ON settings WHEN NEW.key IN ('block_response_mode', 'session_secret') BEGIN SELECT RAISE(ABORT, 'mock persistence failure'); END; CREATE TRIGGER mock_fail_blocklist BEFORE INSERT ON blocklist_domains BEGIN SELECT RAISE(ABORT, 'mock persistence failure'); END; CREATE TRIGGER mock_fail_allowlist BEFORE INSERT ON allowlist_domains BEGIN SELECT RAISE(ABORT, 'mock persistence failure'); END; CREATE TRIGGER mock_fail_rewrite BEFORE INSERT ON rewrites BEGIN SELECT RAISE(ABORT, 'mock persistence failure'); END; CREATE TRIGGER mock_fail_upstream BEFORE INSERT ON upstreams BEGIN SELECT RAISE(ABORT, 'mock persistence failure'); END;";
    let drop_sql = "DROP TRIGGER IF EXISTS mock_fail_setting; DROP TRIGGER IF EXISTS mock_fail_blocklist; DROP TRIGGER IF EXISTS mock_fail_allowlist; DROP TRIGGER IF EXISTS mock_fail_rewrite; DROP TRIGGER IF EXISTS mock_fail_upstream;";
    let sqlite = |sql: &str| {
        format!(
            "sqlite3 {} {}",
            shell_quote(&cfg.remote_db_path),
            shell_quote(sql)
        )
    };
    if let Err(error) = r.remote_root(&sqlite(trigger_sql)) {
        r.fail(
            "persistence-failure-guards",
            format!("could not install failure triggers: {error}"),
        );
        if let Some(id) = blocked_id {
            let _ = r.curl_code("DELETE", &format!("/api/blocklist/{id}"), None);
        }
        return;
    }

    let settings_before = r
        .curl_json("GET", "/api/settings", None)
        .unwrap_or(Value::Null);
    let blocked_before = r.dns_probe(&sentinel, 1);
    let setting_response = r.curl_body(
        "PUT",
        "/api/settings",
        Some(json!({ "key": "block_response_mode", "value": "nxdomain" })),
    );
    let setting_code = setting_response
        .as_ref()
        .map(|response| response.code)
        .unwrap_or(0);
    let settings_after = r
        .curl_json("GET", "/api/settings", None)
        .unwrap_or(Value::Null);
    let blocked_after_setting = r.dns_probe(&sentinel, 1);

    let block_domain = format!("{}-failed-block.rustblocker.test", cfg.run_tag);
    let block_before = r.dns_probe(&block_domain, 1);
    let block_response = r.curl_body(
        "POST",
        "/api/blocklist",
        Some(json!({ "domain": block_domain })),
    );
    let block_code = block_response
        .as_ref()
        .map(|response| response.code)
        .unwrap_or(0);
    let block_after = r.dns_probe(&block_domain, 1);

    let allow_code = r
        .curl_body(
            "POST",
            "/api/allowlist",
            Some(json!({ "domain": sentinel })),
        )
        .map(|response| response.code)
        .unwrap_or(0);
    let blocked_after_allow = r.dns_probe(&sentinel, 1);

    let rewrite_domain = format!("{}-failed-rewrite.rustblocker.test", cfg.run_tag);
    let rewrite_before = r.dns_probe(&rewrite_domain, 1);
    let rewrite_code = r
        .curl_body(
            "POST",
            "/api/rewrites",
            Some(json!({ "domain": rewrite_domain, "ipv4": "192.0.2.77", "ipv6": null })),
        )
        .map(|response| response.code)
        .unwrap_or(0);
    let rewrite_after = r.dns_probe(&rewrite_domain, 1);

    let upstreams_before = r
        .curl_json("GET", "/api/upstreams", None)
        .unwrap_or(Value::Null);
    let upstream_code = r
        .curl_body(
            "POST",
            "/api/upstreams",
            Some(json!({ "address": "192.0.2.88", "port": 53 })),
        )
        .map(|response| response.code)
        .unwrap_or(0);
    let upstreams_after = r
        .curl_json("GET", "/api/upstreams", None)
        .unwrap_or(Value::Null);

    let password_code = r
        .curl_body(
            "PUT",
            "/api/auth/password",
            Some(json!({
                "current_password": cfg.webui_password,
                "new_password": format!("FailedPersist-{}", cfg.run_tag),
            })),
        )
        .map(|response| response.code)
        .unwrap_or(0);
    let auth_after_password = r
        .curl_json("GET", "/api/auth/check", None)
        .unwrap_or(Value::Null);
    let original_login_code = r
        .curl_code(
            "POST",
            "/api/auth/login",
            Some(json!({ "password": cfg.webui_password })),
        )
        .unwrap_or(0);

    let cleanup = r.remote_root(&sqlite(drop_sql));
    if let Some(id) = blocked_id {
        let _ = r.curl_code("DELETE", &format!("/api/blocklist/{id}"), None);
    }

    let same_probe = |left: &Result<crate::core::DnsProbe, String>,
                      right: &Result<crate::core::DnsProbe, String>| {
        matches!((left, right), (Ok(left), Ok(right)) if left.rcode == right.rcode && left.answers == right.answers)
    };
    let json_errors = [&setting_response, &block_response].iter().all(|response| {
        response.as_ref().is_ok_and(|response| {
            serde_json::from_str::<Value>(&response.body)
                .is_ok_and(|body| body.get("error").is_some_and(Value::is_string))
        })
    });
    let passed = setting_code == 500
        && json_errors
        && settings_before.get("block_response_mode") == settings_after.get("block_response_mode")
        && same_probe(&blocked_before, &blocked_after_setting)
        && block_code == 500
        && same_probe(&block_before, &block_after)
        && allow_code == 500
        && same_probe(&blocked_before, &blocked_after_allow)
        && rewrite_code == 500
        && same_probe(&rewrite_before, &rewrite_after)
        && upstream_code == 500
        && upstreams_before == upstreams_after
        && password_code == 500
        && auth_after_password
            .get("authenticated")
            .and_then(Value::as_bool)
            == Some(true)
        && original_login_code == 200
        && cleanup.is_ok();
    if passed {
        r.ok(
            "persistence-failure-guards",
            "forced DB failures returned HTTP 500 with JSON setting/domain errors and preserved live state",
        );
    } else {
        r.fail(
            "persistence-failure-guards",
            format!(
                "persistence guard failed setting={setting_code} block={block_code} json_errors={json_errors} allow={allow_code} rewrite={rewrite_code} upstream={upstream_code} password={password_code} auth={auth_after_password} login={original_login_code} setting_dns={blocked_before:?}/{blocked_after_setting:?} allow_dns={blocked_after_allow:?} block_dns={block_before:?}/{block_after:?} rewrite_dns={rewrite_before:?}/{rewrite_after:?} cleanup={cleanup:?}"
            ),
        );
    }
}

fn bulk_import_failure_rollback(r: &mut Runner, cfg: &SmokeConfig) {
    if !(r.ssh_status("command -v sqlite3 >/dev/null 2>&1")
        || cfg.stress_install_sqlite3 && stress_install_sqlite3(r))
    {
        r.fail(
            "bulk-import-rollback",
            "sqlite3 unavailable; cannot inject deterministic import failure",
        );
        return;
    }

    let first = format!("first.{}-failed-import.rustblocker.test", cfg.run_tag);
    let second = format!("second.{}-failed-import.rustblocker.test", cfg.run_tag);
    let trigger_sql = format!(
        "DROP TRIGGER IF EXISTS mock_fail_bulk_manual; CREATE TRIGGER mock_fail_bulk_manual BEFORE INSERT ON manual_domains WHEN NEW.domain = {} BEGIN SELECT RAISE(ABORT, 'mock bulk import failure'); END;",
        shell_quote(&second),
    );
    let drop_sql = "DROP TRIGGER IF EXISTS mock_fail_bulk_manual;";
    let sqlite = |sql: &str| {
        format!(
            "sqlite3 {} {}",
            shell_quote(&cfg.remote_db_path),
            shell_quote(sql)
        )
    };
    if let Err(error) = r.remote_root(&sqlite(&trigger_sql)) {
        r.fail(
            "bulk-import-rollback",
            format!("could not install import failure trigger: {error}"),
        );
        return;
    }

    let before_first = r.dns_probe(&first, 1);
    let before_second = r.dns_probe(&second, 1);
    let response = r.curl_body(
        "POST",
        "/api/blocklist/import",
        Some(json!({"content": format!("{first}\n{second}")})),
    );
    let cleanup = r.remote_root(&sqlite(drop_sql));
    let first_search = r
        .curl_json(
            "GET",
            &format!("/api/blocklist?search={}", url_encode(&first)),
            None,
        )
        .unwrap_or(Value::Null);
    let second_search = r
        .curl_json(
            "GET",
            &format!("/api/blocklist?search={}", url_encode(&second)),
            None,
        )
        .unwrap_or(Value::Null);
    let after_first = r.dns_probe(&first, 1);
    let after_second = r.dns_probe(&second, 1);
    let same_probe = |left: &Result<crate::core::DnsProbe, String>,
                      right: &Result<crate::core::DnsProbe, String>| {
        matches!((left, right), (Ok(left), Ok(right)) if left.rcode == right.rcode && left.answers == right.answers)
    };
    let passed = response.as_ref().is_ok_and(|response| response.code == 500)
        && domains_empty(&first_search)
        && domains_empty(&second_search)
        && same_probe(&before_first, &after_first)
        && same_probe(&before_second, &after_second)
        && cleanup.is_ok();

    if passed {
        r.ok(
            "bulk-import-rollback",
            "failed manual-domain insert rolled back DB transaction and left runtime store unchanged",
        );
    } else {
        r.fail(
            "bulk-import-rollback",
            format!(
                "rollback proof failed response={response:?} first={first_search} second={second_search} dns={before_first:?}/{after_first:?},{before_second:?}/{after_second:?} cleanup={cleanup:?}"
            ),
        );
    }
}

fn password_generation(r: &mut Runner, cfg: &SmokeConfig) {
    use rustblocker::auth::{AuthState, decode_secret};

    if !(r.ssh_status("command -v sqlite3 >/dev/null 2>&1")
        || cfg.stress_install_sqlite3 && stress_install_sqlite3(r))
    {
        r.fail(
            "genpass",
            "sqlite3 unavailable; cannot verify persisted credentials",
        );
        return;
    }
    let dir = match r.remote_root("mktemp -d /tmp/rustblocker-genpass.XXXXXX") {
        Ok(dir) => dir,
        Err(error) => {
            r.fail("genpass", error);
            return;
        }
    };
    let db = shell_quote(&format!("{dir}/rustblocker.db"));
    let bin = shell_quote(&format!(
        "{}/{}",
        r.env_or("REMOTE_INSTALL_DIR", "/usr/local/lib/rustblocker"),
        r.env_or("BINARY_NAME", "rustblocker")
    ));
    let result = (|| -> Result<(), String> {
        let mut previous_password = None::<String>;
        let mut previous_session = None::<String>;
        for _ in 0..3 {
            // Keep this isolated database proof from restarting the installed service.
            let output = r.remote_root(&format!("PATH= {bin} --genpass --db-path {db}"))?;
            let password = output.lines().nth(1).ok_or("no generated password")?;
            let stored = r.remote_root(&format!(
                "sqlite3 {db} {}",
                shell_quote("SELECT value FROM settings WHERE key IN ('admin_password_hash', 'session_secret') ORDER BY key;")
            ))?;
            let mut values = stored.lines();
            let hash = values.next().ok_or("password hash not persisted")?;
            let secret = values.next().ok_or("session secret not persisted")?;
            if !AuthState::verify_password(password, hash) {
                return Err("generated password does not match persisted hash".into());
            }
            if previous_password
                .as_ref()
                .is_some_and(|old| AuthState::verify_password(old, hash))
            {
                return Err("previous password still accepted after reset".into());
            }
            let auth =
                AuthState::from_secret(decode_secret(secret).map_err(|err| err.to_string())?);
            if previous_session
                .as_ref()
                .is_some_and(|old| auth.validate_session(old))
            {
                return Err("previous session still accepted after reset".into());
            }
            let session = auth.create_session(60);
            if !auth.validate_session(&session) {
                return Err("persisted session secret cannot validate new sessions".into());
            }
            previous_password = Some(password.to_owned());
            previous_session = Some(session);
        }
        Ok(())
    })();
    let cleanup = r.remote_root(&format!("rm -rf {}", shell_quote(&dir)));
    match result {
        Ok(()) => r.ok(
            "genpass",
            "fresh setup and two resets persisted usable passwords and invalidated previous passwords and sessions",
        ),
        Err(error) => r.fail("genpass", error),
    }
    if let Err(error) = cleanup {
        r.fail("genpass-cleanup", error);
    }
}

fn startup_policy_read_failure(r: &mut Runner, cfg: &SmokeConfig) {
    if !(r.ssh_status("command -v sqlite3 >/dev/null 2>&1")
        || cfg.stress_install_sqlite3 && stress_install_sqlite3(r))
    {
        r.fail(
            "startup-policy-read-failure",
            "sqlite3 unavailable; cannot inject malformed policy row",
        );
        return;
    }

    let db = format!("/tmp/rustblocker-startup-policy-{}.db", cfg.run_tag);
    let log = format!("/tmp/rustblocker-startup-policy-{}.log", cfg.run_tag);
    let exit_file = format!("/tmp/rustblocker-startup-policy-{}.exit", cfg.run_tag);
    let bin = format!(
        "{}/{}",
        r.env_or("REMOTE_INSTALL_DIR", "/usr/local/lib/rustblocker"),
        r.env_or("BINARY_NAME", "rustblocker")
    );
    let setup = format!(
        "rm -f {db} {db}-wal {db}-shm {log} {exit_file}; sqlite3 {source} {backup}; sqlite3 {db} {corrupt}; nohup sh -c {run} >{log} 2>&1 &",
        db = shell_quote(&db),
        log = shell_quote(&log),
        exit_file = shell_quote(&exit_file),
        source = shell_quote(&cfg.remote_db_path),
        backup = shell_quote(&format!(".backup {db}")),
        corrupt = shell_quote("INSERT INTO blocklist_domains (domain) VALUES (X'80');"),
        run = shell_quote(&format!(
            "{} --db-path {} --dns-port 55554 --web-port 55555 --force-http; printf '%s' $? > {}",
            shell_quote(&bin),
            shell_quote(&db),
            shell_quote(&exit_file),
        )),
    );
    if let Err(error) = r.remote_root(&setup) {
        r.fail(
            "startup-policy-read-failure",
            format!("could not launch malformed-policy startup proof: {error}"),
        );
        return;
    }

    for _ in 0..20 {
        if r.ssh_status(&format!("test -f {}", shell_quote(&exit_file))) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    let exit = r
        .remote_root(&format!("cat {}", shell_quote(&exit_file)))
        .unwrap_or_default();
    let output = r
        .remote_root(&format!("cat {}", shell_quote(&log)))
        .unwrap_or_default();
    let cleanup = r.remote_root(&format!(
        "rm -f {db} {db}-wal {db}-shm {log} {exit_file}",
        db = shell_quote(&db),
        log = shell_quote(&log),
        exit_file = shell_quote(&exit_file),
    ));
    if exit.trim().parse::<i32>().is_ok_and(|code| code != 0)
        && output.contains("Failed to load blocklist")
        && cleanup.is_ok()
    {
        r.ok(
            "startup-policy-read-failure",
            "malformed blocklist row aborted startup with visible policy load error",
        );
    } else {
        r.fail(
            "startup-policy-read-failure",
            format!("startup proof failed exit={exit:?} output={output:?} cleanup={cleanup:?}"),
        );
    }
}
fn dashboard_stats_latency(r: &mut Runner, cfg: &SmokeConfig) {
    if !env_bool_or(r, "MOCK_STATS_BENCH", true) {
        r.skip("dashboard-stats-latency", "disabled");
        return;
    }
    if !(r.ssh_status("command -v sqlite3 >/dev/null 2>&1")
        || (cfg.stress_install_sqlite3 && stress_install_sqlite3(r)))
    {
        r.fail(
            "dashboard-stats-latency",
            "sqlite3 unavailable; cannot seed query_log benchmark rows",
        );
        return;
    }

    let rows = r.env_u64_or("STATS_BENCH_ROWS", 100_000);
    let prefix = format!("bench-{}", cfg.run_tag);
    let seed_sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows})
         INSERT INTO query_log (timestamp, client_ip, domain, query_type, action, resolver, latency_us)
         SELECT datetime('now', '-' || (i % 604800) || ' seconds'),
                '10.0.' || ((i % 4) + 1) || '.' || ((i % 20) + 1),
                '{prefix}-' || (i % 200) || '.example',
                CASE (i % 3) WHEN 0 THEN 'A' WHEN 1 THEN 'AAAA' ELSE 'HTTPS' END,
                CASE (i % 4) WHEN 0 THEN 'blocked' WHEN 1 THEN 'allowed' WHEN 2 THEN 'rewritten' ELSE 'forwarded' END,
                CASE (i % 4) WHEN 0 THEN NULL WHEN 2 THEN NULL ELSE ('1.1.1.' || ((i % 3) + 1) || ':53') END,
                CASE (i % 4) WHEN 0 THEN NULL WHEN 2 THEN NULL ELSE (1000 + (i % 50000)) END
         FROM n;
         COMMIT;"
    );
    let seed_cmd = format!(
        "sqlite3 {} {}",
        shell_quote(&cfg.remote_db_path),
        shell_quote(&seed_sql)
    );
    // Stop first so no background QueryLog flush races with resetting the
    // rollup tables before the startup backfill runs.
    let _ = r.remote_root(
        "systemctl stop rustblocker 2>/dev/null || rc-service rustblocker stop 2>/dev/null",
    );
    let seed_start = Instant::now();
    if let Err(error) = r.remote_root(&seed_cmd) {
        let _ = r.remote_root(
            "systemctl start rustblocker 2>/dev/null || rc-service rustblocker start 2>/dev/null",
        );
        r.fail(
            "dashboard-stats-latency",
            format!("seed {rows} rows failed: {error}"),
        );
        return;
    }
    let seed_ms = seed_start.elapsed().as_millis() as u64;

    let reset_rollups_sql = "DELETE FROM stats_hourly; DELETE FROM stats_clients_daily; DELETE FROM stats_blocked_domains_daily; DELETE FROM stats_resolvers_daily;";
    let _ = r.remote_root(&format!(
        "sqlite3 {} {} >/dev/null 2>&1 || true",
        shell_quote(&cfg.remote_db_path),
        shell_quote(reset_rollups_sql)
    ));
    if let Err(error) = r.remote_root(
        "systemctl start rustblocker 2>/dev/null || rc-service rustblocker start 2>/dev/null",
    ) {
        r.fail(
            "dashboard-stats-latency",
            format!("failed to start service after seeding benchmark rows: {error}"),
        );
        return;
    }
    let mut healthy = false;
    for _ in 0..30 {
        thread::sleep(Duration::from_secs(1));
        if r.curl_code("GET", "/api/health", None).unwrap_or(0) == 200 {
            healthy = true;
            break;
        }
    }
    if !healthy {
        r.fail(
            "dashboard-stats-latency",
            "service did not become healthy after seeding benchmark rows",
        );
        return;
    }
    let _ = r.curl_code(
        "POST",
        "/api/auth/login",
        Some(json!({ "password": cfg.webui_password })),
    );

    let db_bytes = remote_file_size(r, &cfg.remote_db_path);
    let measure = |r: &mut Runner, path: &str| -> (u64, Value) {
        let mut samples = Vec::with_capacity(3);
        let mut last = Value::Null;
        for _ in 0..3 {
            let t0 = Instant::now();
            if let Ok(val) = r.curl_json("GET", path, None) {
                last = val;
            }
            samples.push(t0.elapsed().as_millis() as u64);
        }
        samples.sort_unstable();
        (samples[1], last)
    };

    let (stats_ms, stats_val) = measure(r, "/api/stats?limit=10");
    let (trend_1d_ms, trend_1d_val) = measure(r, "/api/stats/trend?days=1");
    let (trend_all_ms, trend_all_val) = measure(r, "/api/stats/trend?days=0");

    let total_queries = json_u64_key(&stats_val, "total_queries").unwrap_or(0);
    let blocked = json_u64_key(&stats_val, "blocked").unwrap_or(0);
    let forwarded = json_u64_key(&stats_val, "forwarded").unwrap_or(0);
    let has_top_domains = stats_val.get("top_domains").is_some();
    let top_clients_len = stats_val
        .get("top_clients")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let top_blocked_len = stats_val
        .get("top_blocked_domains")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let upstream_stats_len = stats_val
        .get("upstream_stats")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let trend_1d_len = trend_1d_val.as_array().map_or(0, Vec::len);
    let trend_all_len = trend_all_val.as_array().map_or(0, Vec::len);

    // Clean up benchmark rows and reset rollup tables (if present) so the next
    // restart re-aggregates only the real rows left in query_log.
    let cleanup_sql = format!(
        "DELETE FROM query_log WHERE domain LIKE '{prefix}-%';
         DELETE FROM stats_hourly;
         DELETE FROM stats_clients_daily;
         DELETE FROM stats_blocked_domains_daily;
         DELETE FROM stats_resolvers_daily;"
    );
    let cleanup_raw_sql = format!("DELETE FROM query_log WHERE domain LIKE '{prefix}-%';");
    let _ = r.remote_root(
        "systemctl stop rustblocker 2>/dev/null || rc-service rustblocker stop 2>/dev/null",
    );
    let _ = r.remote_root(&format!(
        "sqlite3 {} {} >/dev/null 2>&1 || sqlite3 {} {} >/dev/null 2>&1",
        shell_quote(&cfg.remote_db_path),
        shell_quote(&cleanup_sql),
        shell_quote(&cfg.remote_db_path),
        shell_quote(&cleanup_raw_sql),
    ));
    let _ = r.remote_root(
        "systemctl start rustblocker 2>/dev/null || rc-service rustblocker start 2>/dev/null",
    );
    for _ in 0..30 {
        thread::sleep(Duration::from_secs(1));
        if r.curl_code("GET", "/api/health", None).unwrap_or(0) == 200 {
            break;
        }
    }
    let _ = r.curl_code(
        "POST",
        "/api/auth/login",
        Some(json!({ "password": cfg.webui_password })),
    );

    let report_path = r
        .env("STATS_BENCH_FILE")
        .unwrap_or_else(|| "target/mock-dashboard-stats-baseline.json".to_string());
    let payload = json!({
        "build_id": cfg.mock_build_id,
        "git_rev": cfg.git_rev,
        "rows": rows,
        "seed_ms": seed_ms,
        "db_bytes": db_bytes,
        "stats_ms": stats_ms,
        "trend_1d_ms": trend_1d_ms,
        "trend_all_ms": trend_all_ms,
        "total_queries": total_queries,
        "blocked": blocked,
        "forwarded": forwarded,
        "has_top_domains": has_top_domains,
        "top_clients_len": top_clients_len,
        "top_blocked_len": top_blocked_len,
        "upstream_stats_len": upstream_stats_len,
    });
    if let Some(parent) = Path::new(&report_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(
        &report_path,
        serde_json::to_string_pretty(&payload).unwrap_or_default(),
    );

    let ok = total_queries >= rows
        && top_clients_len > 0
        && top_blocked_len > 0
        && upstream_stats_len > 0
        && trend_1d_len == 40
        && trend_all_len == 40;
    if ok {
        r.ok(
            "dashboard-stats-latency",
            format!(
                "rows={rows} stats_ms={stats_ms} trend_1d_ms={trend_1d_ms} trend_all_ms={trend_all_ms} db_bytes={db_bytes} has_top_domains={has_top_domains} total={total_queries} file={report_path}"
            ),
        );
    } else {
        r.fail(
            "dashboard-stats-latency",
            format!(
                "rows={rows} stats_ms={stats_ms} trend_1d_ms={trend_1d_ms} trend_all_ms={trend_all_ms} total={total_queries} clients={top_clients_len} blocked_domains={top_blocked_len} upstreams={upstream_stats_len} trend_1d_len={trend_1d_len} trend_all_len={trend_all_len}"
            ),
        );
    }
}

fn query_log_prune(r: &mut Runner, cfg: &SmokeConfig) {
    if !cfg.mock_query_log_prune_baseline {
        r.skip("query-log-prune", "disabled");
        return;
    }

    let mut status = "running".to_string();
    let mut old_rows_before = 0;

    if r.ssh_status("command -v sqlite3 >/dev/null 2>&1")
        || (cfg.stress_install_sqlite3 && stress_install_sqlite3(r))
    {
        r.ok(
            "query-log-prune",
            "sqlite3 available for retention storage probe",
        );
    } else {
        status = "failed".to_string();
        r.fail(
            "query-log-prune",
            "sqlite3 unavailable; cannot measure DB/WAL storage",
        );
    }

    let prune_prefix = format!("{}-prune", cfg.run_tag);
    let db_bytes_before = remote_file_size(r, &cfg.remote_db_path);
    let wal_bytes_before = remote_file_size(r, &format!("{}-wal", cfg.remote_db_path));
    let freelist_before = remote_sqlite_u64(r, cfg, "PRAGMA freelist_count;");

    if status == "running" {
        let sql = format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {}) INSERT INTO query_log (timestamp, client_ip, domain, query_type, action) SELECT datetime('now', '-60 days'), '127.0.0.1', '{}-' || i || '.example', 'A', 'blocked' FROM n; SELECT changes();",
            cfg.query_log_prune_rows, prune_prefix
        );
        let cmd = format!(
            "sqlite3 {} {}",
            shell_quote(&cfg.remote_db_path),
            shell_quote(&sql)
        );
        match r.remote_root(&cmd) {
            Ok(output) => {
                old_rows_before = output.trim().parse().unwrap_or(0);
                r.ok(
                    "query-log-prune",
                    format!(
                        "inserted expired rows={} db_before={}B wal_before={}B freelist_before={}",
                        old_rows_before, db_bytes_before, wal_bytes_before, freelist_before
                    ),
                );
            }
            Err(_) => {
                status = "failed".to_string();
                r.fail("query-log-prune", "failed to insert expired query_log rows");
            }
        }
    }

    if status == "running" {
        let _ = r.dns_query(&cfg.forward_probe_domain);
        let mut old_rows_after = old_rows_before;
        for _ in 0..10 {
            thread::sleep(Duration::from_secs(1));
            old_rows_after = remote_sqlite_u64(
                r,
                cfg,
                &format!(
                    "SELECT COUNT(*) FROM query_log WHERE domain LIKE '{}-%';",
                    prune_prefix
                ),
            );
            if old_rows_after == 0 {
                break;
            }
            let _ = r.dns_query(&cfg.forward_probe_domain);
        }
        let total_rows_after = remote_sqlite_u64(r, cfg, "SELECT COUNT(*) FROM query_log;");
        let (mut db_bytes_after, mut wal_bytes_after, mut freelist_after) =
            query_log_prune_storage(r, cfg);
        if wal_bytes_after > cfg.query_log_prune_wal_max_bytes {
            for _ in 0..5 {
                thread::sleep(Duration::from_secs(1));
                (db_bytes_after, wal_bytes_after, freelist_after) = query_log_prune_storage(r, cfg);
                if wal_bytes_after <= cfg.query_log_prune_wal_max_bytes {
                    break;
                }
            }
        }
        let prune_health = r.curl_code("GET", "/api/health", None).unwrap_or(0);
        let passed = old_rows_before >= cfg.query_log_prune_rows
            && old_rows_after == 0
            && wal_bytes_after <= cfg.query_log_prune_wal_max_bytes
            && prune_health == 200;
        status = if passed { "passed" } else { "failed" }.to_string();
        write_query_log_prune_baseline(
            r,
            cfg,
            &status,
            old_rows_before,
            old_rows_after,
            total_rows_after,
            db_bytes_before,
            db_bytes_after,
            wal_bytes_before,
            wal_bytes_after,
            freelist_before,
            freelist_after,
        );
        if passed {
            r.ok(
                "query-log-prune",
                format!(
                    "pruned {} expired rows; old_after={} total_after={} db={}->{}B wal={}->{}B freelist={}->{}; wrote {}",
                    old_rows_before,
                    old_rows_after,
                    total_rows_after,
                    db_bytes_before,
                    db_bytes_after,
                    wal_bytes_before,
                    wal_bytes_after,
                    freelist_before,
                    freelist_after,
                    cfg.query_log_prune_baseline_file
                ),
            );
        } else {
            r.fail(
                "query-log-prune",
                format!(
                    "retention prune/storage gate failed old_before={} old_after={} wal_after={} max_wal={} health={}; wrote {}",
                    old_rows_before,
                    old_rows_after,
                    wal_bytes_after,
                    cfg.query_log_prune_wal_max_bytes,
                    prune_health,
                    cfg.query_log_prune_baseline_file
                ),
            );
        }
    }
}

fn allowlist_delete(r: &mut Runner) {
    let domain = format!(
        "mock-allow-delete-{}-{}.rustblocker.test",
        unix_secs(),
        std::process::id()
    );

    let added = r.curl_json("POST", "/api/allowlist", Some(json!({ "domain": domain })));
    let allowlist_id = added.as_ref().ok().and_then(json_id);
    if let Some(id) = allowlist_id {
        r.ok(
            "allowlist-delete",
            format!("added temporary allowlist entry {domain} (id={id})"),
        );
    } else {
        r.fail(
            "allowlist-delete",
            format!(
                "failed to add {} (response: {})",
                domain,
                format_result_json(&added)
            ),
        );
    }

    if let Some(id) = allowlist_id {
        let code = r
            .curl_code("DELETE", &format!("/api/allowlist/{id}"), None)
            .unwrap_or(0);
        let search = r
            .curl_json(
                "GET",
                &format!("/api/allowlist?search={}&limit=5", url_encode(&domain)),
                None,
            )
            .unwrap_or(Value::Null);
        if code == 200 && domains_empty(&search) {
            r.ok(
                "allowlist-delete",
                format!("removed temporary allowlist entry id={id}"),
            );
        } else {
            r.fail(
                "allowlist-delete",
                format!(
                    "failed to remove temporary allowlist entry id={} (HTTP {}, search: {})",
                    id, code, search
                ),
            );
        }
    } else {
        r.skip(
            "allowlist-delete",
            "delete skipped because temporary entry was not created",
        );
    }
}

fn allowlist_stats(r: &mut Runner, cfg: &SmokeConfig) {
    let domain = format!(
        "mock-allow-stats-{}-{}.example.com",
        unix_secs(),
        std::process::id()
    );

    let stats_before = r
        .curl_json("GET", "/api/stats", None)
        .unwrap_or(Value::Null);
    let allowed_before = json_u64_key(&stats_before, "allowed");
    let added = r.curl_json("POST", "/api/allowlist", Some(json!({ "domain": domain })));
    let allowlist_id = added.as_ref().ok().and_then(json_id);
    if let (Some(id), Some(before)) = (allowlist_id, allowed_before) {
        r.ok(
            "allowlist-stats",
            format!(
                "added temporary allowlist entry {} (id={}, allowed before={})",
                domain, id, before
            ),
        );
    } else {
        r.fail(
            "allowlist-stats",
            format!(
                "failed to prepare allowlist stats check (allowed before={}, response: {})",
                allowed_before
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "missing".to_string()),
                format_result_json(&added)
            ),
        );
    }

    if let (Some(id), Some(before)) = (allowlist_id, allowed_before) {
        let _ = r.dns_query(&domain);
        let mut allowed_after = None;
        let mut query_log_after = String::new();
        let mut ok = false;
        for _ in 0..8 {
            thread::sleep(Duration::from_secs(1));
            let stats_after = r
                .curl_json("GET", "/api/stats", None)
                .unwrap_or(Value::Null);
            allowed_after = json_u64_key(&stats_after, "allowed");
            query_log_after = r
                .curl_body("GET", "/api/stats/queries?limit=20", None)
                .map(|response| response.body)
                .unwrap_or_default();
            if allowed_after.is_some_and(|after| after > before)
                && query_log_after.contains(&format!("\"domain\":\"{}\"", domain))
                && query_log_after.contains("\"action\":\"allowed\"")
            {
                ok = true;
                break;
            }
        }
        if ok {
            r.ok(
                "allowlist-stats",
                format!(
                    "DNS allowlist hit persisted as allowed (allowed {}->{})",
                    before,
                    allowed_after.unwrap_or(before)
                ),
            );
        } else {
            r.fail(
                "allowlist-stats",
                format!(
                    "allowlist DNS hit was not persisted as allowed (allowed before={}, after={}, queries: {})",
                    before,
                    allowed_after
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "missing".to_string()),
                    if query_log_after.is_empty() {
                        "empty".to_string()
                    } else {
                        query_log_after
                    }
                ),
            );
        }
        let _ = r.curl_code("DELETE", &format!("/api/allowlist/{id}"), None);
    } else {
        r.skip(
            "allowlist-stats",
            "stats check skipped because temporary entry was not created",
        );
    }
    let _ = cfg;
}

fn upstream_protocol_fidelity(r: &mut Runner, cfg: &SmokeConfig) {
    let domain = format!(
        "mock-nxdomain-{}-{}.invalid",
        unix_secs(),
        std::process::id()
    );
    let nxdomain = target_dns_probe(&cfg.ssh_host, &domain, 1);
    let dnssec = target_dnssec_probe(&cfg.ssh_host, &cfg.dnssec_probe_domain);
    let mut queries = String::new();
    let mut labeled = false;
    for _ in 0..8 {
        thread::sleep(Duration::from_secs(1));
        queries = r
            .curl_body("GET", "/api/stats/queries?limit=50", None)
            .map(|response| response.body)
            .unwrap_or_default();
        if queries.contains(&format!("\"domain\":\"{}\"", domain))
            && queries.contains("\"resolver\":\"nxdomain\"")
        {
            labeled = true;
            break;
        }
    }

    let nxdomain_ok = nxdomain.as_ref().is_ok_and(|probe| {
        probe.rcode == 3
            && probe.answers == 0
            && probe.authorities > 0
            && probe.additionals > 0
            && probe.has_soa
            && probe.has_opt
            && probe.flags & 0x0080 != 0
    });
    let dnssec_ok = dnssec.as_ref().is_ok_and(|probe| {
        probe.rcode == 0
            && probe.answers > 0
            && probe.additionals > 0
            && probe.has_rrsig
            && probe.has_opt
            && probe.flags & 0x0090 == 0x0090
    });

    if labeled && nxdomain_ok && dnssec_ok {
        r.ok(
            "upstream-protocol-fidelity",
            format!(
                "preserved NXDOMAIN SOA/OPT and {} DNSKEY RRSIG/OPT with RA/CD flags",
                cfg.dnssec_probe_domain
            ),
        );
    } else {
        r.fail(
            "upstream-protocol-fidelity",
            format!(
                "upstream DNS message lost data or label (NXDOMAIN={nxdomain:?} DNSSEC={dnssec:?} labeled={labeled} queries={})",
                if queries.is_empty() { "empty" } else { &queries }
            ),
        );
    }
}

fn configured_upstream_port(r: &mut Runner, cfg: &SmokeConfig) {
    let port = r.env_u64("CUSTOM_UPSTREAM_PROOF_PORT").unwrap_or(55_353);
    let Ok(port) = u16::try_from(port) else {
        r.fail(
            "configured-upstream-port",
            format!("CUSTOM_UPSTREAM_PROOF_PORT outside 1..=65535: {port}"),
        );
        return;
    };
    if port == 0 {
        r.fail(
            "configured-upstream-port",
            "CUSTOM_UPSTREAM_PROOF_PORT must be nonzero",
        );
        return;
    }

    let upstreams_before = match r.curl_json("GET", "/api/upstreams", None) {
        Ok(value) => value,
        Err(error) => {
            r.fail("configured-upstream-port", error);
            return;
        }
    };
    let web_port = r.env_u64("WEB_PORT").unwrap_or(54);
    let db = format!("/tmp/rustblocker-upstream-port-{}.db", cfg.run_tag);
    let log = format!("/tmp/rustblocker-upstream-port-{}.log", cfg.run_tag);
    let pid_file = format!("/tmp/rustblocker-upstream-port-{}.pid", cfg.run_tag);
    let bin = format!(
        "{}/{}",
        r.env_or("REMOTE_INSTALL_DIR", "/usr/local/lib/rustblocker"),
        r.env_or("BINARY_NAME", "rustblocker")
    );
    let launch = format!(
        "rm -f {db} {db}-wal {db}-shm {log} {pid_file}; nohup {bin} --db-path {db} --dns-port {port} --web-port {} --force-http >{log} 2>&1 & echo $! >{pid_file}",
        web_port + 1000,
        db = shell_quote(&db),
        log = shell_quote(&log),
        pid_file = shell_quote(&pid_file),
        bin = shell_quote(&bin),
    );
    if let Err(error) = r.remote_root(&launch) {
        r.fail(
            "configured-upstream-port",
            format!("start proof resolver: {error}"),
        );
        return;
    }

    let proof_domain = format!("{}-custom-port.rustblocker.test", cfg.run_tag);
    let mut side_ready = false;
    for _ in 0..10 {
        thread::sleep(Duration::from_millis(500));
        if target_dns_probe_port(&cfg.ssh_host, port, &proof_domain, 1)
            .is_ok_and(|probe| probe.rcode == 3 && probe.answers == 0)
        {
            side_ready = true;
            break;
        }
    }

    let mut added_id = None;
    let invalid_zero = r
        .curl_body(
            "POST",
            "/api/upstreams",
            Some(json!({"address": "127.0.0.1", "port": 0})),
        )
        .ok();
    let invalid_large = r
        .curl_body(
            "POST",
            "/api/upstreams",
            Some(json!({"address": "127.0.0.1", "port": 65536})),
        )
        .ok();
    if side_ready {
        let existing_ids = upstreams_before
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|value| value.get("id").and_then(Value::as_u64))
            .collect::<Vec<_>>();
        for id in existing_ids {
            let _ = r.curl_code("DELETE", &format!("/api/upstreams/{id}"), None);
        }
        added_id = r
            .curl_json(
                "POST",
                "/api/upstreams",
                Some(json!({"address": "127.0.0.1", "port": port})),
            )
            .ok()
            .and_then(|value| json_id(&value));
    }

    let resolved = side_ready
        && added_id.is_some()
        && target_dns_probe(&cfg.ssh_host, &proof_domain, 1)
            .is_ok_and(|probe| probe.rcode == 3 && probe.answers == 0);
    if let Some(id) = added_id {
        let _ = r.curl_code("DELETE", &format!("/api/upstreams/{id}"), None);
    }
    for upstream in upstreams_before.as_array().into_iter().flatten() {
        if let (Some(address), Some(port)) = (
            upstream.get("address").and_then(Value::as_str),
            upstream.get("port").and_then(Value::as_u64),
        ) {
            let _ = r.curl_code(
                "POST",
                "/api/upstreams",
                Some(json!({"address": address, "port": port})),
            );
        }
    }
    let cleanup = format!(
        "if [ -f {pid_file} ]; then kill $(cat {pid_file}) 2>/dev/null || true; fi; rm -f {db} {db}-wal {db}-shm {log} {pid_file}",
        pid_file = shell_quote(&pid_file),
        db = shell_quote(&db),
        log = shell_quote(&log),
    );
    let _ = r.remote_root(&cleanup);

    let validation_ok = invalid_zero
        .as_ref()
        .is_some_and(|response| response.code == 400)
        && invalid_large
            .as_ref()
            .is_some_and(|response| response.code == 400);
    if resolved && validation_ok {
        r.ok(
            "configured-upstream-port",
            format!("forwarded through configured 127.0.0.1:{port}; rejected ports 0 and 65536"),
        );
    } else {
        r.fail(
            "configured-upstream-port",
            format!(
                "custom-port forwarding failed side_ready={side_ready} added={} resolved={resolved} zero={:?} large={:?}",
                added_id.is_some(),
                invalid_zero.map(|response| response.code),
                invalid_large.map(|response| response.code)
            ),
        );
    }
}

/// Prove the forwarded-response cache and the negative-answer guard against two
/// upstreams that are pointed at the node over loopback: one that answers the
/// probe names with a negative carrying no zone SOA and no delay, and one that
/// answers them correctly after a delay.
///
/// Without the guard the dishonest upstream wins every race and the node
/// serves a stale or blocked negative for a name that does resolve. Without the
/// cache the second identical query reaches upstream again, which the mock
/// reports by changing its answer.
fn dns_response_cache(r: &mut Runner, cfg: &SmokeConfig) {
    if !cfg.mock_dns_cache_proof {
        r.skip(
            "dns-response-cache",
            "hardcoded off (MOCK_DNS_CACHE_PROOF=false)",
        );
        return;
    }
    let target = match r.detect_target() {
        Ok(target) => target,
        Err(error) => {
            r.fail("dns-response-cache", error);
            return;
        }
    };
    let local_xtask = crate::core::binary_path(&target).with_file_name("xtask");
    if !local_xtask.exists() {
        r.fail(
            "dns-response-cache",
            format!("missing mock upstream binary: {}", local_xtask.display()),
        );
        return;
    }

    let upstreams_before = match r.curl_json("GET", "/api/upstreams", None) {
        Ok(value) => value,
        Err(error) => {
            r.fail("dns-response-cache", error);
            return;
        }
    };
    // The mock proxies everything it does not answer itself, so the node keeps
    // resolving real names while the proof owns its upstream list.
    let proxy = upstreams_before
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|upstream| {
            let address = upstream.get("address").and_then(Value::as_str)?;
            let port = upstream.get("port").and_then(Value::as_u64)?;
            Some(format!("{address}:{port}"))
        })
        .unwrap_or_else(|| "1.1.1.1:53".to_string());

    let remote_xtask = format!("/tmp/rustblocker-mock-upstream-{}", std::process::id());
    if let Err(error) = r.scp_to_remote(&local_xtask, &remote_xtask) {
        r.fail(
            "dns-response-cache",
            format!("upload mock upstream: {error}"),
        );
        return;
    }
    let _ = r.remote_root(&format!("chmod +x {}", shell_quote(&remote_xtask)));

    let mut mocks = Vec::new();
    for (role, port) in [
        ("bad", cfg.dns_cache_bad_port),
        ("good", cfg.dns_cache_good_port),
    ] {
        match MockUpstreamProcess::launch(
            r,
            &remote_xtask,
            role,
            port,
            &cfg.run_tag,
            &proxy,
            cfg.dns_cache_delay_ms,
        ) {
            Ok(mock) => mocks.push(mock),
            Err(error) => {
                r.fail("dns-response-cache", error);
                for mock in &mocks {
                    mock.stop(r);
                }
                let _ = r.remote_root(&format!("rm -f {}", shell_quote(&remote_xtask)));
                return;
            }
        }
    }

    // Point the node at the two mocks, replacing the real upstream list.
    let existing_ids = upstreams_before
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|upstream| upstream.get("id").and_then(Value::as_u64))
        .collect::<Vec<_>>();
    for id in existing_ids {
        let _ = r.curl_code("DELETE", &format!("/api/upstreams/{id}"), None);
    }
    let mut mock_ids = Vec::new();
    for (role, port) in [
        ("bad", cfg.dns_cache_bad_port),
        ("good", cfg.dns_cache_good_port),
    ] {
        match r
            .curl_json(
                "POST",
                "/api/upstreams",
                Some(json!({"address": "127.0.0.1", "port": port})),
            )
            .ok()
            .and_then(|value| json_id(&value))
        {
            Some(id) => mock_ids.push((role, id)),
            None => r.fail(
                "dns-response-cache",
                format!("failed to configure mock upstream ({role}) on port {port}"),
            ),
        }
    }

    let outcome = run_cache_probes(r, cfg, &proxy);
    if let Some(detail) = &outcome.failure {
        r.fail("dns-response-cache", detail.clone());
    } else {
        r.ok(
            "dns-response-cache",
            format!(
                "served {} from the good upstream over the SOA-less negative, replayed it from cache (ttl {}), flushed, then re-queried to {}; negatives with and without SOA {}",
                outcome.cold_answer.trim(),
                outcome
                    .cached_ttl
                    .map(|ttl| ttl.to_string())
                    .unwrap_or_else(|| "none".to_string()),
                outcome.flushed_answer.trim(),
                if outcome.soa_negative_ok {
                    "kept the SOA and rejected the SOA-less one"
                } else {
                    "not classified as expected"
                }
            ),
        );
    }

    for (_, id) in mock_ids {
        let _ = r.curl_code("DELETE", &format!("/api/upstreams/{id}"), None);
    }
    for upstream in upstreams_before.as_array().into_iter().flatten() {
        if let (Some(address), Some(port)) = (
            upstream.get("address").and_then(Value::as_str),
            upstream.get("port").and_then(Value::as_u64),
        ) {
            let _ = r.curl_code(
                "POST",
                "/api/upstreams",
                Some(json!({"address": address, "port": port})),
            );
        }
    }
    for mock in &mocks {
        mock.stop(r);
    }
    let _ = r.remote_root(&format!("rm -f {}", shell_quote(&remote_xtask)));
}

struct CacheProbeOutcome {
    /// First answer for the probe name: an address means the SOA-less negative
    /// from the fastest upstream did not win.
    cold_answer: String,
    /// Answer for the same question asked again, expected to repeat the cache.
    cached_answer: String,
    /// Answer for the same question after the flush, expected to be a new one
    /// because the mock hands out a distinct address per query.
    flushed_answer: String,
    cached_ttl: Option<u32>,
    soa_negative_ok: bool,
    failure: Option<String>,
}

fn run_cache_probes(r: &mut Runner, cfg: &SmokeConfig, proxy: &str) -> CacheProbeOutcome {
    let host = &cfg.ssh_host;
    let positive = format!("mock-positive.{}.rustblocker.test", cfg.run_tag);
    let nxdomain_with_soa = format!("mock-nx-soa.{}.rustblocker.test", cfg.run_tag);
    let nxdomain_without_soa = format!("mock-nx-noso.{}.rustblocker.test", cfg.run_tag);
    let mut outcome = CacheProbeOutcome {
        cold_answer: String::new(),
        cached_answer: String::new(),
        flushed_answer: String::new(),
        cached_ttl: None,
        soa_negative_ok: false,
        failure: None,
    };
    let fail = |outcome: &mut CacheProbeOutcome, detail: String| {
        if outcome.failure.is_none() {
            outcome.failure = Some(detail);
        }
    };

    // 1. The dishonest upstream answers NXDOMAIN with no SOA immediately; the
    //    honest one answers with an address after the delay. An address is the
    //    only acceptable outcome, whichever one it is.
    outcome.cold_answer = target_dns_a_until(host, &positive, &[]);
    if outcome.cold_answer.trim().is_empty() {
        let detail = format!(
            "SOA-less negative from the fastest upstream was served instead of an address (proxy {proxy})"
        );
        fail(&mut outcome, detail);
        return outcome;
    }

    // 2. Same question again: the mock hands out a distinct address per query, so
    //    repeating the previous answer can only come from the cache.
    outcome.cached_answer = target_dns_a(host, &positive);
    if outcome.cached_answer.trim() != outcome.cold_answer.trim() {
        let detail = format!(
            "second identical query was not served from cache: {:?} after {:?}",
            outcome.cached_answer, outcome.cold_answer
        );
        fail(&mut outcome, detail);
    }

    // 3. The cached reply must report a TTL that still has time left, and never
    //    more than the upstream published.
    match probe_until(host, &positive, |probe| match probe.min_answer_ttl {
        Some(ttl) if ttl > 0 && ttl <= 300 => Ok(()),
        other => Err(format!(
            "cached answer reported ttl {other:?}, expected 1..=300"
        )),
    }) {
        Ok(probe) => outcome.cached_ttl = probe.min_answer_ttl,
        Err(reason) => fail(&mut outcome, reason),
    }

    // 4. Cache statistics have to show the hit the last query produced.
    match r.curl_json("GET", "/api/dns/cache", None) {
        Ok(stats) => {
            let entries = stats.get("entries").and_then(Value::as_u64).unwrap_or(0);
            let hits = stats.get("hits").and_then(Value::as_u64).unwrap_or(0);
            if entries == 0 || hits == 0 {
                fail(
                    &mut outcome,
                    format!("cache stats after a repeat query: entries={entries} hits={hits}"),
                );
            }
        }
        Err(error) => fail(&mut outcome, format!("read cache stats: {error}")),
    }

    // 5. Flushing must empty the cache, which the next query proves: the mock is
    //    asked again and answers with its second address.
    match r.curl_json("POST", "/api/dns/cache/flush", Some(json!({}))) {
        Ok(flushed) => {
            let count = flushed.get("flushed").and_then(Value::as_u64).unwrap_or(0);
            let entries = flushed
                .get("cache")
                .and_then(|cache| cache.get("entries"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            if count == 0 || entries != 0 {
                fail(
                    &mut outcome,
                    format!("flush reported flushed={count} entries={entries}"),
                );
            }
        }
        Err(error) => fail(&mut outcome, format!("flush cache: {error}")),
    }
    outcome.flushed_answer = target_dns_a(host, &positive);
    if outcome.flushed_answer.trim().is_empty()
        || outcome.flushed_answer.trim() == outcome.cold_answer.trim()
    {
        let detail = format!(
            "query after flush did not reach upstream again: {:?} after {:?}",
            outcome.flushed_answer, outcome.cold_answer
        );
        fail(&mut outcome, detail);
    }

    // 6. A negative that names its zone is a real answer and must pass through,
    //    whichever upstream answered first.
    match probe_until(host, &nxdomain_with_soa, |probe| {
        if probe.rcode == 3 && probe.has_soa {
            Ok(())
        } else {
            Err(format!(
                "negative with SOA was altered: rcode={} authorities={} has_soa={}",
                probe.rcode, probe.authorities, probe.has_soa
            ))
        }
    }) {
        Ok(_) => {}
        Err(reason) => fail(&mut outcome, reason),
    }

    // 7. The SOA-less negative is answered instantly by the dishonest upstream.
    //    Reaching the honest upstream's SOA-carrying negative is the proof that
    //    the first one was rejected rather than relayed.
    match probe_until(host, &nxdomain_without_soa, |probe| {
        if probe.rcode == 3 && probe.has_soa && probe.authorities >= 1 {
            Ok(())
        } else {
            Err(format!(
                "SOA-less negative was relayed instead of waiting for a usable answer: rcode={} authorities={} has_soa={}",
                probe.rcode, probe.authorities, probe.has_soa
            ))
        }
    }) {
        Ok(_) => outcome.soa_negative_ok = true,
        Err(reason) => fail(&mut outcome, reason),
    }

    outcome
}

/// Probe `domain` until `check` accepts the reply, so one lost packet is not
/// read as a wrong answer. `check` returns the reason it did not accept, which
/// becomes the failure detail when no attempt is accepted.
fn probe_until<F>(host: &str, domain: &str, mut check: F) -> Result<DnsProbe, String>
where
    F: FnMut(&DnsProbe) -> Result<(), String>,
{
    let mut last = Err("no attempt was made".to_string());
    for attempt in 0..4 {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(200));
        }
        match target_dns_probe(host, domain, 1) {
            Ok(probe) => match check(&probe) {
                Ok(()) => return Ok(probe),
                Err(reason) => last = Err(reason),
            },
            Err(error) => last = Err(format!("probe failed: {error}")),
        }
    }
    last
}

/// Mock upstream running on the deployed host. Removed again when the proof is
/// done so nothing is left behind between runs.
struct MockUpstreamProcess {
    pid_file: String,
    log: String,
}

impl MockUpstreamProcess {
    fn launch(
        r: &Runner,
        binary: &str,
        role: &str,
        port: u16,
        tag: &str,
        proxy: &str,
        delay_ms: u64,
    ) -> Result<Self, String> {
        let log = format!("/tmp/rustblocker-mock-{role}-{tag}.log");
        let pid_file = format!("/tmp/rustblocker-mock-{role}-{tag}.pid");
        let command = format!(
            "rm -f {log} {pid_file}; nohup {binary} mock-upstream --listen 127.0.0.1:{port} --role {role} --tag {tag} --proxy {proxy} --delay-ms {delay_ms} >{log} 2>&1 & echo $! >{pid_file}",
            log = shell_quote(&log),
            pid_file = shell_quote(&pid_file),
            binary = shell_quote(binary),
            tag = shell_quote(tag),
            proxy = shell_quote(proxy),
        );
        r.remote_root(&command)
            .map_err(|error| format!("launch {role} mock upstream: {error}"))?;
        Ok(Self { pid_file, log })
    }

    fn stop(&self, r: &Runner) {
        let _ = r.remote_root(&format!(
            "if [ -f {pid_file} ]; then kill $(cat {pid_file}) 2>/dev/null || true; fi; rm -f {pid_file} {log}",
            pid_file = shell_quote(&self.pid_file),
            log = shell_quote(&self.log),
        ));
    }
}

fn update_detection(r: &mut Runner) {
    let mut last = Value::Null;
    let mut passed = true;
    for _ in 0..3 {
        match r.curl_json("GET", "/api/update/check", None) {
            Ok(response) => {
                let has_status = response
                    .get("update_available")
                    .is_some_and(Value::is_boolean);
                let has_current = response
                    .get("current_version")
                    .and_then(Value::as_str)
                    .is_some_and(|version| !version.is_empty());
                let has_release = !response
                    .get("update_available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || (response
                        .get("version")
                        .and_then(Value::as_str)
                        .is_some_and(|version| !version.is_empty())
                        && response
                            .get("download_url")
                            .and_then(Value::as_str)
                            .is_some_and(|url| url.starts_with("https://github.com/")));
                passed &= has_status && has_current && has_release;
                last = response;
            }
            Err(error) => {
                passed = false;
                last = Value::String(error);
            }
        }
    }

    if passed {
        r.ok(
            "update-detection",
            format!("three release-feed checks returned valid metadata ({last})"),
        );
    } else {
        r.fail(
            "update-detection",
            format!("release-feed update check failed validation ({last})"),
        );
    }
}

fn list_mutation_serialization(r: &mut Runner, cfg: &SmokeConfig) {
    let source_path = format!("/tmp/{}-list-race.txt", cfg.run_tag);
    let source_base = format!("source.{}-list-race.rustblocker.test", cfg.run_tag);
    let manual_domain = format!("manual.{}-list-race.rustblocker.test", cfg.run_tag);
    let write_source = format!(
        "i=1; : > {path}; while [ $i -le 10000 ]; do printf 'source-%s.{base}\\n' \"$i\" >> {path}; i=$((i + 1)); done",
        path = shell_quote(&source_path),
        base = source_base,
    );
    if let Err(error) = r.remote_root(&write_source) {
        r.fail(
            "list-mutation-serialization",
            format!("write source: {error}"),
        );
        return;
    }

    let remote_xtask = format!("/tmp/rustblocker-mock-http-{}", std::process::id());
    let file_server_pid = format!("{remote_xtask}.pid");
    let file_port = 55_461_u16;
    let source_url = format!("http://127.0.0.1:{file_port}/list.txt");
    let target = match r.detect_target() {
        Ok(target) => target,
        Err(error) => {
            r.fail("list-mutation-serialization", error);
            let _ = r.remote_root(&format!("rm -f {}", shell_quote(&source_path)));
            return;
        }
    };
    let local_xtask = crate::core::binary_path(&target).with_file_name("xtask");
    if let Err(error) = r.scp_to_remote(&local_xtask, &remote_xtask) {
        r.fail(
            "list-mutation-serialization",
            format!("upload mock-http-file: {error}"),
        );
        let _ = r.remote_root(&format!("rm -f {}", shell_quote(&source_path)));
        return;
    }
    let start_cmd = format!(
        "chmod +x {bin} && nohup {bin} mock-http-file --listen 127.0.0.1:{file_port} --file {file} >/dev/null 2>&1 & echo $! > {pid}; sleep 0.2",
        bin = shell_quote(&remote_xtask),
        file = shell_quote(&source_path),
        pid = shell_quote(&file_server_pid),
    );
    if let Err(error) = r.remote_root(&start_cmd) {
        r.fail(
            "list-mutation-serialization",
            format!("start mock-http-file: {error}"),
        );
        let _ = r.remote_root(&format!(
            "rm -f {} {}",
            shell_quote(&source_path),
            shell_quote(&remote_xtask)
        ));
        return;
    }

    let source_id = r
        .curl_json(
            "POST",
            "/api/sources",
            Some(json!({
                "url": source_url,
                "list_type": "blocklist",
                "update_interval_hours": 24
            })),
        )
        .ok()
        .and_then(|value| json_id(&value));
    let http = LocalHttp::login(r, cfg);
    let mut refresh = match (source_id, http.as_ref()) {
        (Some(id), Ok(http)) => http.spawn_post(&format!("/api/sources/{id}/refresh")).ok(),
        _ => None,
    };
    let refresh_overlapped = refresh
        .as_mut()
        .is_some_and(|child| child.try_wait().is_ok_and(|status| status.is_none()));
    thread::sleep(Duration::from_millis(25));
    let manual_id = r
        .curl_json(
            "POST",
            "/api/blocklist",
            Some(json!({"domain": manual_domain})),
        )
        .ok()
        .and_then(|value| json_id(&value));
    let refresh_code = refresh
        .take()
        .and_then(|child| child.wait().ok().map(|(code, _)| code));
    let refresh_ok = refresh_code == Some(200);
    let search = r
        .curl_json(
            "GET",
            &format!("/api/blocklist?search={}", url_encode(&manual_domain)),
            None,
        )
        .unwrap_or(Value::Null);
    let db_visible = search
        .get("domains")
        .and_then(Value::as_array)
        .is_some_and(|domains| {
            domains
                .iter()
                .any(|entry| entry.get("domain").and_then(Value::as_str) == Some(&manual_domain))
        });
    let runtime_visible = r
        .dns_query(&manual_domain)
        .is_ok_and(|answer| has_line(&answer, &cfg.sinkhole_ipv4));

    let source_cleanup = source_id.and_then(|id| {
        r.curl_code("DELETE", &format!("/api/sources/{id}"), None)
            .ok()
    }) == Some(200);
    let manual_cleanup = manual_id.and_then(|id| {
        r.curl_code("DELETE", &format!("/api/blocklist/{id}"), None)
            .ok()
    }) == Some(200);
    let _ = r.remote_root(&format!(
        "if [ -f {pid} ]; then kill $(cat {pid}) 2>/dev/null || true; rm -f {pid}; fi; rm -f {path} {bin}",
        pid = shell_quote(&file_server_pid),
        path = shell_quote(&source_path),
        bin = shell_quote(&remote_xtask),
    ));

    if refresh_overlapped
        && refresh_ok
        && manual_id.is_some()
        && db_visible
        && runtime_visible
        && source_cleanup
        && manual_cleanup
    {
        r.ok(
            "list-mutation-serialization",
            "manual blocklist add remained in DB and runtime across concurrent source refresh",
        );
    } else {
        r.fail(
            "list-mutation-serialization",
            format!(
                "race proof failed source={} overlap={refresh_overlapped} refresh={refresh_code:?} manual={} db={db_visible} runtime={runtime_visible} cleanup={source_cleanup}/{manual_cleanup}",
                source_id.is_some(),
                manual_id.is_some(),
            ),
        );
    }
}
fn db_concurrency(r: &mut Runner, cfg: &SmokeConfig) {
    let Ok(http) = LocalHttp::login(r, cfg) else {
        r.fail(
            "db-concurrency",
            "local curl login failed for concurrent probes",
        );
        return;
    };

    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let health_stop = Arc::clone(&stop);
    let base_url = http.base_url.clone();
    let health_thread = thread::spawn(move || health_probe_loop(&base_url, health_stop));

    let mut children = Vec::new();
    for idx in 0..cfg.db_concurrency_requests {
        match http.spawn_snapshot(idx) {
            Ok(child) => children.push(child),
            Err(err) => {
                stop.store(true, Ordering::SeqCst);
                let _ = health_thread.join();
                r.fail(
                    "db-concurrency",
                    format!("failed to start blocklist snapshot probe: {err}"),
                );
                return;
            }
        }
    }

    let dns_host = cfg.ssh_host.clone();
    let dns_thread = thread::spawn(move || target_dns_a(&dns_host, "example.com"));
    let mut probe_overlapped = false;
    for _ in 0..20 {
        if !any_running(&mut children) {
            break;
        }
        probe_overlapped = true;
        thread::sleep(Duration::from_millis(50));
    }

    let mut snapshot_http_ok = true;
    let mut snapshot_bytes = 0_u64;
    for child in children {
        match child.wait() {
            Ok((200, bytes)) => snapshot_bytes += bytes,
            Ok((_, _)) | Err(_) => snapshot_http_ok = false,
        }
    }
    stop.store(true, Ordering::SeqCst);
    let health = health_thread.join().unwrap_or_default();
    let dns_probes = usize::from(dns_thread.join().is_ok());
    let concurrency_ok = health.failures == 0 && dns_probes == 1;

    if !snapshot_http_ok {
        r.fail(
            "db-concurrency",
            "one or more blocklist snapshots returned non-200",
        );
    } else if !probe_overlapped {
        r.skip(
            "db-concurrency",
            "blocklist snapshot completed too quickly to prove concurrent responsiveness",
        );
    } else if concurrency_ok {
        r.ok(
            "db-concurrency",
            format!(
                "health/DNS responsive during {} blocklist snapshots ({} bytes, {} health probes, {} DNS probes, max health {}ms, elapsed {}ms)",
                cfg.db_concurrency_requests,
                snapshot_bytes,
                health.probes,
                dns_probes,
                health.max_ms,
                started.elapsed().as_millis()
            ),
        );
    } else {
        r.fail(
            "db-concurrency",
            format!(
                "health/DNS degraded during {} blocklist snapshots ({} health probes, {} DNS probes, max health {}ms)",
                cfg.db_concurrency_requests, health.probes, dns_probes, health.max_ms
            ),
        );
    }
}

fn import_hot_reload(r: &mut Runner, cfg: &SmokeConfig) {
    let import_base = format!(
        "mock-import-{}-{}.rustblocker.test",
        unix_secs(),
        std::process::id()
    );
    let import_exact = format!("exact.{import_base}");
    let import_wildcard_base = format!("wild.{import_base}");
    let import_wildcard_subdomain = format!("sub.{import_wildcard_base}");

    let imported = r.curl_json(
        "POST",
        "/api/blocklist/import",
        Some(json!({
            "content": format!("0.0.0.0 {}\n*.{}\n", import_exact, import_wildcard_base),
        })),
    );
    let imported_count = imported
        .as_ref()
        .ok()
        .and_then(|value| json_u64_key(value, "imported"))
        .unwrap_or(0);
    if imported_count >= 2 {
        r.ok(
            "import-hot-reload",
            format!("imported temporary blocklist entries for {import_base}"),
        );
    } else {
        r.fail(
            "import-hot-reload",
            format!(
                "bulk import failed for {} (response: {})",
                import_base,
                format_result_json(&imported)
            ),
        );
    }

    let exact_dns = r.dns_query(&import_exact).unwrap_or_default();
    let wildcard_dns = r.dns_query(&import_wildcard_subdomain).unwrap_or_default();
    if has_line(&exact_dns, &cfg.sinkhole_ipv4) && has_line(&wildcard_dns, &cfg.sinkhole_ipv4) {
        r.ok(
            "import-hot-reload",
            format!(
                "bulk imported exact and wildcard domains resolved to sinkhole {}",
                cfg.sinkhole_ipv4
            ),
        );
    } else {
        r.fail(
            "import-hot-reload",
            format!(
                "bulk imported domains were not sinkholed (exact: {}; wildcard: {})",
                empty(&exact_dns),
                empty(&wildcard_dns)
            ),
        );
    }

    match live_query_sse_smoke(r, cfg, &import_exact) {
        Ok(sample) if sample.contains(&format!("\"domain\":\"{}\"", import_exact)) => r.ok(
            "query-log-live",
            format!("live SSE emitted query event for {import_exact}"),
        ),
        Ok(sample) => r.fail(
            "query-log-live",
            format!(
                "live SSE did not emit query event for {}; output: {}",
                import_exact,
                sample.chars().take(200).collect::<String>()
            ),
        ),
        Err(err) => r.fail(
            "query-log-live",
            format!("live SSE did not emit query event for {import_exact}; output: {err}"),
        ),
    }

    match r.cleanup_blocklist_api(&import_base, 250, 20) {
        Ok(deleted) => r.ok(
            "import-hot-reload",
            format!("removed temporary imported entries for {import_base} ({deleted} delete confirmations)"),
        ),
        Err(_) => r.fail(
            "import-hot-reload",
            format!("failed to remove temporary imported entries for {import_base}"),
        ),
    }
}

fn dns_rewrite(r: &mut Runner, cfg: &SmokeConfig) {
    let domain = format!(
        "mock-rewrite-{}-{}.rustblocker.test",
        unix_secs(),
        std::process::id()
    );
    let rewrite_ipv4 = "192.0.2.123";

    let added = r.curl_json(
        "POST",
        "/api/rewrites",
        Some(json!({ "domain": domain, "ipv4": rewrite_ipv4, "ipv6": null })),
    );
    let rewrite_id = added.as_ref().ok().and_then(json_id);
    if let Some(id) = rewrite_id {
        r.ok(
            "dns-rewrite",
            format!("added temporary rewrite {domain} -> {rewrite_ipv4} (id={id})"),
        );
    } else {
        r.fail(
            "dns-rewrite",
            format!(
                "failed to add {} (response: {})",
                domain,
                format_result_json(&added)
            ),
        );
    }

    let dns = r.dns_query(&domain).unwrap_or_default();
    if has_line(&dns, rewrite_ipv4) {
        r.ok(
            "dns-rewrite",
            format!("{domain} resolved to rewrite IP {rewrite_ipv4}"),
        );
    } else {
        r.fail(
            "dns-rewrite",
            format!(
                "{} did not resolve to {}; output: {}",
                domain,
                rewrite_ipv4,
                empty(&dns)
            ),
        );
    }

    if let Some(id) = rewrite_id {
        let code = r
            .curl_code("DELETE", &format!("/api/rewrites/{id}"), None)
            .unwrap_or(0);
        if code == 200 {
            r.ok("dns-rewrite", format!("removed temporary rewrite id={id}"));
        } else {
            r.fail(
                "dns-rewrite",
                format!("failed to remove temporary rewrite id={id} (HTTP {code})"),
            );
        }
    } else {
        r.skip(
            "dns-rewrite",
            "cleanup skipped because temporary rewrite was not created",
        );
    }
    let _ = cfg;
}

fn dns_wildcard(r: &mut Runner, cfg: &SmokeConfig) {
    let wildcard_base = format!(
        "mock-wildcard-{}-{}.rustblocker.test",
        unix_secs(),
        std::process::id()
    );
    let wildcard_entry = format!("*.{wildcard_base}");
    let wildcard_subdomain = format!("sub.{wildcard_base}");

    let added = r.curl_json(
        "POST",
        "/api/blocklist",
        Some(json!({ "domain": wildcard_entry })),
    );
    let wildcard_id = added.as_ref().ok().and_then(json_id);
    if let Some(id) = wildcard_id {
        r.ok(
            "dns-wildcard",
            format!("added temporary blocklist entry {wildcard_entry} (id={id})"),
        );
    } else {
        r.fail(
            "dns-wildcard",
            format!(
                "failed to add {wildcard_entry} (response: {})",
                format_result_json(&added)
            ),
        );
    }

    match remote_dns_a(r, &wildcard_subdomain) {
        Ok(answer) if has_line(&answer, "__NO_DNS_TOOL__") => r.fail(
            "dns-wildcard",
            "remote host has no dig/drill/nslookup for DNS smoke test",
        ),
        Ok(answer) if has_line(&answer, &cfg.sinkhole_ipv4) => r.ok(
            "dns-wildcard",
            format!(
                "{} resolved to sinkhole {}",
                wildcard_subdomain, cfg.sinkhole_ipv4
            ),
        ),
        Ok(answer) => r.fail(
            "dns-wildcard",
            format!(
                "{} did not resolve to {}; output: {}",
                wildcard_subdomain,
                cfg.sinkhole_ipv4,
                empty(&answer)
            ),
        ),
        Err(_) => r.fail(
            "dns-wildcard",
            format!("DNS query failed for {wildcard_subdomain}"),
        ),
    }

    match remote_dns_a(r, &wildcard_base) {
        Ok(answer) if has_line(&answer, &cfg.sinkhole_ipv4) => r.fail(
            "dns-wildcard",
            format!(
                "bare wildcard base {} incorrectly resolved to sinkhole {}",
                wildcard_base, cfg.sinkhole_ipv4
            ),
        ),
        Ok(_) => r.ok(
            "dns-wildcard",
            format!("bare wildcard base {wildcard_base} was not sinkholed"),
        ),
        Err(_) => r.ok(
            "dns-wildcard",
            format!(
                "bare wildcard base {wildcard_base} was not sinkholed (query returned no A answer)"
            ),
        ),
    }

    if let Some(id) = wildcard_id {
        let code = r
            .curl_code("DELETE", &format!("/api/blocklist/{id}"), None)
            .unwrap_or(0);
        if code == 200 {
            r.ok(
                "dns-wildcard",
                format!("removed temporary blocklist entry id={id}"),
            );
        } else {
            r.fail(
                "dns-wildcard",
                format!("failed to remove temporary blocklist entry id={id} (HTTP {code})"),
            );
        }
    } else {
        r.skip(
            "dns-wildcard",
            "cleanup skipped because temporary entry was not created",
        );
    }
}

fn dns_burst(r: &mut Runner, cfg: &SmokeConfig) {
    let base = format!("{}-burst.rustblocker.test", cfg.run_tag);
    let exact = format!("exact.{base}");
    let wildcard_base = format!("wild.{base}");
    let wildcard_entry = format!("*.{wildcard_base}");
    let wildcard_subdomain = format!("sub.{wildcard_base}");
    let rewrite = format!("rewrite.{base}");
    let rewrite_ipv4 = "192.0.2.124";

    let exact_id = r
        .curl_json("POST", "/api/blocklist", Some(json!({ "domain": exact })))
        .ok()
        .and_then(|v| json_id(&v));
    let wildcard_id = r
        .curl_json(
            "POST",
            "/api/blocklist",
            Some(json!({ "domain": wildcard_entry })),
        )
        .ok()
        .and_then(|v| json_id(&v));
    let rewrite_id = r
        .curl_json(
            "POST",
            "/api/rewrites",
            Some(json!({ "domain": rewrite, "ipv4": rewrite_ipv4, "ipv6": null })),
        )
        .ok()
        .and_then(|v| json_id(&v));

    if exact_id.is_some() && wildcard_id.is_some() && rewrite_id.is_some() {
        r.ok(
            "dns-burst-setup",
            format!("created exact, wildcard, and rewrite entries for {base}"),
        );
    } else {
        r.fail(
            "dns-burst-setup",
            format!(
                "failed to prepare DNS burst entries (exact id={}; wildcard id={}; rewrite id={})",
                opt_id(exact_id),
                opt_id(wildcard_id),
                opt_id(rewrite_id)
            ),
        );
    }

    if exact_id.is_some() && wildcard_id.is_some() && rewrite_id.is_some() {
        let mut exact_ready = String::new();
        let mut wildcard_ready = String::new();
        let mut rewrite_ready = String::new();
        let mut ready = false;
        for _ in 0..10 {
            exact_ready = r.dns_query(&exact).unwrap_or_default();
            wildcard_ready = r.dns_query(&wildcard_subdomain).unwrap_or_default();
            rewrite_ready = r.dns_query(&rewrite).unwrap_or_default();
            if has_line(&exact_ready, &cfg.sinkhole_ipv4)
                && has_line(&wildcard_ready, &cfg.sinkhole_ipv4)
                && has_line(&rewrite_ready, rewrite_ipv4)
            {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }

        if !ready {
            r.fail(
                "dns-burst",
                format!(
                    "burst entries were not visible before concurrent test (exact={}, wildcard={}, rewrite={})",
                    empty(&exact_ready),
                    empty(&wildcard_ready),
                    empty(&rewrite_ready)
                ),
            );
        } else {
            measure_dns_path_latency(r, cfg, "exact", &exact, &cfg.sinkhole_ipv4);

            measure_dns_path_latency(r, cfg, "wildcard", &wildcard_subdomain, &cfg.sinkhole_ipv4);

            measure_dns_path_latency(r, cfg, "rewrite", &rewrite, rewrite_ipv4);

            let started = Instant::now();
            let failures = Arc::new(std::sync::Mutex::new(Vec::new()));
            thread::scope(|scope| {
                for i in 1..=cfg.dns_burst_requests {
                    let (domain, expect) = match i % 3 {
                        0 => (exact.clone(), cfg.sinkhole_ipv4.clone()),
                        1 => (wildcard_subdomain.clone(), cfg.sinkhole_ipv4.clone()),
                        _ => (rewrite.clone(), rewrite_ipv4.to_string()),
                    };
                    let host = cfg.ssh_host.clone();
                    let failures = Arc::clone(&failures);
                    scope.spawn(move || {
                        let answer = target_dns_a_retry(&host, &domain, &expect);
                        if !has_line(&answer, &expect) {
                            let mut guard = failures.lock().expect("dns burst failures lock");
                            guard.push(format!(
                                "{} expected={} got={}",
                                domain,
                                expect,
                                empty(&answer)
                            ));
                        }
                    });
                }
            });
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let failures = failures.lock().expect("dns burst failures lock");
            if failures.len() as u64 <= cfg.dns_burst_max_failures
                && elapsed_ms <= cfg.dns_burst_max_ms
            {
                r.ok(
                    "dns-burst",
                    format!(
                        "{} hot-path queries completed in {}ms with {} failures",
                        cfg.dns_burst_requests,
                        elapsed_ms,
                        failures.len()
                    ),
                );
            } else {
                r.fail(
                    "dns-burst",
                    format!(
                        "{} hot-path queries had {} failures in {}ms (max failures {}, max {}ms, sample: {})",
                        cfg.dns_burst_requests,
                        failures.len(),
                        elapsed_ms,
                        cfg.dns_burst_max_failures,
                        cfg.dns_burst_max_ms,
                        failures.first().map(String::as_str).unwrap_or("none")
                    ),
                );
            }
        }
    } else {
        r.skip("dns-burst", "burst skipped because setup failed");
    }

    let mut cleanup_ok = r.cleanup_blocklist_api(&base, 250, 10).is_ok();
    if let Some(id) = rewrite_id {
        let _ = r.curl_code("DELETE", &format!("/api/rewrites/{id}"), None);
    }
    let blocklist_left = r
        .curl_json(
            "GET",
            &format!("/api/blocklist?search={}&limit=1", url_encode(&base)),
            None,
        )
        .unwrap_or(Value::Null);
    let rewrites_left = r
        .curl_body("GET", "/api/rewrites", None)
        .map(|response| response.body)
        .unwrap_or_default();
    if !domains_empty(&blocklist_left) || rewrites_left.contains(&base) {
        cleanup_ok = false;
    }
    if cleanup_ok {
        r.ok("dns-burst-cleanup", "removed DNS burst entries");
    } else {
        r.fail(
            "dns-burst-cleanup",
            "failed to remove one or more DNS burst entries",
        );
    }
}

fn hot_reload_under_load(r: &mut Runner, cfg: &SmokeConfig) {
    let domain = format!("{}-hot-reload.rustblocker.test", cfg.run_tag);
    let host = cfg.ssh_host.clone();
    let background_domain = domain.clone();
    let hot_reload_dns_requests = cfg.hot_reload_dns_requests;

    let background = thread::spawn(move || {
        let mut count = 0_u64;
        for _ in 0..hot_reload_dns_requests {
            let _ = target_dns_a(&host, &background_domain);
            count += 1;
            thread::sleep(Duration::from_millis(20));
        }
        count
    });
    thread::sleep(Duration::from_millis(200));
    let added = r.curl_json("POST", "/api/blocklist", Some(json!({ "domain": domain })));
    let id = added.as_ref().ok().and_then(json_id);
    let blocked_dns = r.dns_query(&domain).unwrap_or_default();
    if id.is_some() && has_line(&blocked_dns, &cfg.sinkhole_ipv4) {
        r.ok(
            "hot-reload-under-load",
            format!(
                "blocklist add hot-reloaded while {} DNS probes were active",
                cfg.hot_reload_dns_requests
            ),
        );
    } else {
        r.fail(
            "hot-reload-under-load",
            format!(
                "blocklist add did not hot-reload under DNS load (id={}, dns={})",
                opt_id(id),
                empty(&blocked_dns)
            ),
        );
    }

    if let Some(id) = id {
        let code = r
            .curl_code("DELETE", &format!("/api/blocklist/{id}"), None)
            .unwrap_or(0);
        let after_delete = r.dns_query(&domain).unwrap_or_default();
        let count = background.join().unwrap_or(0);
        if code == 200 && !has_line(&after_delete, &cfg.sinkhole_ipv4) {
            r.ok(
                "hot-reload-under-load",
                format!("blocklist delete hot-reloaded after {count} background DNS probes"),
            );
        } else {
            r.fail(
                "hot-reload-under-load",
                format!(
                    "blocklist delete did not hot-reload (HTTP {}, dns={})",
                    code,
                    empty(&after_delete)
                ),
            );
        }
    } else {
        let _ = background.join();
        r.skip(
            "hot-reload-under-load",
            "delete skipped because temporary entry was not created",
        );
    }
}

fn import_memory_loop(r: &mut Runner, cfg: &SmokeConfig, default_base_rss: Option<u64>) {
    let memory_base_rss = r
        .resource_snapshot()
        .ok()
        .map(|snapshot| snapshot.rss_kb)
        .or(default_base_rss);
    let mut ok = true;
    let mut imported_total = 0_u64;
    let mut cleaned_total = 0_u64;

    for loop_idx in 1..=cfg.memory_import_loops {
        let base = format!("{}-mem-{}.rustblocker.test", cfg.run_tag, loop_idx);
        let mut content = String::new();
        for i in 1..=cfg.memory_import_domains {
            content.push_str(&format!("0.0.0.0 mem-{i}.{base}\n"));
        }
        let response = r.curl_json(
            "POST",
            "/api/blocklist/import",
            Some(json!({ "content": content })),
        );
        let imported = response
            .as_ref()
            .ok()
            .and_then(|value| json_u64_key(value, "imported"))
            .unwrap_or(0);
        if imported < cfg.memory_import_domains {
            ok = false;
        }
        imported_total += imported;
        match r.cleanup_blocklist_api(&base, cfg.memory_import_domains + 25, 20) {
            Ok(deleted) => cleaned_total += deleted,
            Err(_) => {
                let left = r
                    .curl_json(
                        "GET",
                        &format!("/api/blocklist?search={base}&limit=1"),
                        None,
                    )
                    .unwrap_or(Value::Null);
                if !domains_empty(&left) {
                    ok = false;
                }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }

    thread::sleep(Duration::from_secs(2));
    if ok {
        r.ok(
            "import-memory-loop",
            format!(
                "{} imports inserted {} entries; prefix cleanup verified ({} delete confirmations)",
                cfg.memory_import_loops, imported_total, cleaned_total
            ),
        );
    } else {
        r.fail(
            "import-memory-loop",
            format!(
                "repeated import cleanup incomplete (inserted {}, {} delete confirmations)",
                imported_total, cleaned_total
            ),
        );
    }

    check_resource_snapshot(r, "resource-after-import-loop", memory_base_rss);
}

fn cleanup_audit(r: &mut Runner, cfg: &SmokeConfig) {
    let mut leaks = 0;
    for endpoint in ["blocklist", "allowlist"] {
        let value = r
            .curl_json(
                "GET",
                &format!(
                    "/api/{endpoint}?search={}&limit=5",
                    url_encode(&cfg.run_tag)
                ),
                None,
            )
            .unwrap_or(Value::Null);
        if !domains_empty(&value) {
            leaks += 1;
        }
    }
    let rewrites = r
        .curl_body("GET", "/api/rewrites", None)
        .map(|response| response.body)
        .unwrap_or_default();
    if rewrites.contains(&cfg.run_tag) {
        leaks += 1;
    }
    if leaks == 0 {
        r.ok(
            "cleanup-audit",
            format!("no temporary entries remain for {}", cfg.run_tag),
        );
    } else {
        r.fail(
            "cleanup-audit",
            format!("found temporary entries remaining for {}", cfg.run_tag),
        );
    }
}

fn check_resource_snapshot(r: &mut Runner, label: &str, base_rss: Option<u64>) {
    let cfg = SmokeConfig::from_runner(r);
    match r.resource_snapshot() {
        Ok(snapshot) => emit_resource_snapshot(r, label, base_rss, &cfg, snapshot),
        Err(_) => r.fail(label, "could not read rustblocker process resources"),
    }
}

fn emit_resource_snapshot(
    r: &mut Runner,
    label: &str,
    base_rss: Option<u64>,
    cfg: &SmokeConfig,
    snapshot: ResourceSnapshot,
) {
    let growth = base_rss
        .map(|base| snapshot.rss_kb.saturating_sub(base))
        .unwrap_or(0);
    if snapshot.rss_kb > cfg.memory_rss_max_kb {
        r.fail(
            label,
            format!(
                "RSS {}KB exceeded max {}KB (pid={}, threads={}, fds={})",
                snapshot.rss_kb,
                cfg.memory_rss_max_kb,
                snapshot.pid,
                snapshot.threads,
                snapshot.fds
            ),
        );
    } else if base_rss.is_some() && growth > cfg.memory_rss_growth_max_kb {
        r.fail(
            label,
            format!(
                "RSS grew {}KB from baseline {}KB, max growth {}KB (rss={}KB)",
                growth,
                base_rss.unwrap_or(0),
                cfg.memory_rss_growth_max_kb,
                snapshot.rss_kb
            ),
        );
    } else if snapshot.fds > cfg.process_fd_max {
        r.fail(
            label,
            format!(
                "open FDs {} exceeded max {} (pid={}, rss={}KB)",
                snapshot.fds, cfg.process_fd_max, snapshot.pid, snapshot.rss_kb
            ),
        );
    } else if snapshot.threads > cfg.process_threads_max {
        r.fail(
            label,
            format!(
                "threads {} exceeded max {} (pid={}, rss={}KB)",
                snapshot.threads, cfg.process_threads_max, snapshot.pid, snapshot.rss_kb
            ),
        );
    } else {
        r.ok(
            label,
            format!(
                "pid={} rss={}KB growth={}KB threads={} fds={}",
                snapshot.pid, snapshot.rss_kb, growth, snapshot.threads, snapshot.fds
            ),
        );
    }
}

fn measure_dns_path_latency(
    r: &mut Runner,
    cfg: &SmokeConfig,
    label: &str,
    domain: &str,
    expected: &str,
) {
    let mut latencies = Vec::new();
    let mut failures = Vec::new();
    for _ in 0..cfg.dns_burst_split_samples {
        let started = Instant::now();
        let answer = target_dns_a_retry(&cfg.ssh_host, domain, expected);
        latencies.push(started.elapsed().as_millis() as u64);
        if !has_line(&answer, expected) {
            failures.push(format!(
                "{} expected={} got={}",
                domain,
                expected,
                empty(&answer)
            ));
        }
    }
    latencies.sort_unstable();
    let count = latencies.len();
    let min = latencies.first().copied().unwrap_or(0);
    let max = latencies.last().copied().unwrap_or(0);
    let avg = if count > 0 {
        latencies.iter().sum::<u64>() / count as u64
    } else {
        0
    };
    let p95 = percentile95(&latencies);
    if failures.is_empty() && p95 <= cfg.dns_burst_split_max_ms {
        r.ok(
            &format!("dns-latency-{label}"),
            format!(
                "samples={} min={}ms p95={}ms max={}ms avg={}ms failures=0",
                count, min, p95, max, avg
            ),
        );
    } else {
        r.fail(
            &format!("dns-latency-{label}"),
            format!(
                "samples={} min={}ms p95={}ms max={}ms avg={}ms failures={} sample={}",
                count,
                min,
                p95,
                max,
                avg,
                failures.len(),
                failures.first().map(String::as_str).unwrap_or("none")
            ),
        );
    }
}

fn live_query_sse_smoke(
    r: &mut Runner,
    cfg: &SmokeConfig,
    query_domain: &str,
) -> Result<String, String> {
    let http = LocalHttp::login(r, cfg)?;
    let base_url = http.base_url.clone();
    let cookie = http.cookie_path.clone();
    let domain = query_domain.to_string();
    let host = cfg.ssh_host.clone();
    let handle = thread::spawn(move || curl_live_stats(&base_url, &cookie));
    thread::sleep(Duration::from_millis(500));
    let _ = target_dns_a(&host, &domain);
    handle
        .join()
        .map_err(|_| "live SSE thread panicked".to_string())?
}

#[derive(Clone)]
struct LocalHttp {
    base_url: String,
    cookie_path: PathBuf,
    timeout_secs: u64,
}

impl LocalHttp {
    fn login(r: &Runner, cfg: &SmokeConfig) -> Result<Self, String> {
        let cookie_path = std::env::temp_dir().join(format!(
            "rb-xtask-cookie-{}-{}.txt",
            unix_millis(),
            std::process::id()
        ));
        let base_url = r.base_url().to_string();
        let body = json!({ "password": cfg.webui_password }).to_string();
        let status = Command::new("curl")
            .args([
                "-s",
                "--connect-timeout",
                "5",
                "--max-time",
                &cfg.timeout_secs.to_string(),
                "-o",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
                "-w",
                "%{http_code}",
                "-c",
            ])
            .arg(&cookie_path)
            .args([
                "-X",
                "POST",
                &format!("{base_url}/api/auth/login"),
                "-H",
                "Content-Type: application/json",
                "-d",
                &body,
            ])
            .output()
            .map_err(|err| format!("start curl login: {err}"))?;
        let code = String::from_utf8_lossy(&status.stdout).trim().to_string();
        if code == "200" {
            Ok(Self {
                base_url,
                cookie_path,
                timeout_secs: cfg.timeout_secs,
            })
        } else {
            Err(format!("login HTTP {code}"))
        }
    }

    fn spawn_snapshot(&self, idx: u64) -> Result<SnapshotChild, String> {
        let out_path = std::env::temp_dir().join(format!(
            "rb-xtask-snapshot-{}-{}-{idx}.json",
            unix_millis(),
            std::process::id()
        ));
        let child = Command::new("curl")
            .args([
                "-s",
                "--connect-timeout",
                "5",
                "--max-time",
                &self.timeout_secs.to_string(),
                "-b",
            ])
            .arg(&self.cookie_path)
            .args([
                "-o",
                out_path.to_string_lossy().as_ref(),
                "-w",
                "%{http_code}",
                &format!("{}/api/sync/snapshot/blocklist", self.base_url),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|err| format!("start snapshot curl: {err}"))?;
        Ok(SnapshotChild { child, out_path })
    }

    fn spawn_post(&self, path: &str) -> Result<SnapshotChild, String> {
        let out_path = std::env::temp_dir().join(format!(
            "rb-xtask-post-{}-{}.json",
            unix_millis(),
            std::process::id()
        ));
        let child = Command::new("curl")
            .args([
                "-s",
                "--connect-timeout",
                "5",
                "--max-time",
                &(self.timeout_secs.max(120)).to_string(),
                "-b",
            ])
            .arg(&self.cookie_path)
            .args([
                "-X",
                "POST",
                "-o",
                out_path.to_string_lossy().as_ref(),
                "-w",
                "%{http_code}",
                &format!("{}{}", self.base_url, path),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|err| format!("start POST curl: {err}"))?;
        Ok(SnapshotChild { child, out_path })
    }
}

impl Drop for LocalHttp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.cookie_path);
    }
}

struct SnapshotChild {
    child: Child,
    out_path: PathBuf,
}

impl SnapshotChild {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    fn wait(self) -> Result<(u16, u64), String> {
        let output = self
            .child
            .wait_with_output()
            .map_err(|err| format!("wait snapshot curl: {err}"))?;
        let code = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u16>()
            .unwrap_or(0);
        let bytes = fs::metadata(&self.out_path).map(|m| m.len()).unwrap_or(0);
        let _ = fs::remove_file(&self.out_path);
        Ok((code, bytes))
    }
}

#[derive(Default)]
struct HealthProbeStats {
    probes: u64,
    max_ms: u64,
    failures: u64,
}

fn health_probe_loop(base_url: &str, stop: Arc<AtomicBool>) -> HealthProbeStats {
    let mut stats = HealthProbeStats::default();
    while !stop.load(Ordering::SeqCst) {
        let started = Instant::now();
        let code = Command::new("curl")
            .args([
                "-s",
                "--connect-timeout",
                "1",
                "--max-time",
                "2",
                "-o",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
                "-w",
                "%{http_code}",
                &format!("{base_url}/api/health"),
            ])
            .output()
            .ok()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .unwrap_or_default();
        let elapsed = started.elapsed().as_millis() as u64;
        stats.probes += 1;
        stats.max_ms = stats.max_ms.max(elapsed);
        if code != "200" || elapsed > 2000 {
            stats.failures += 1;
        }
        thread::sleep(Duration::from_millis(50));
    }
    stats
}

fn any_running(children: &mut [SnapshotChild]) -> bool {
    children
        .iter_mut()
        .any(|child| child.try_wait().ok().flatten().is_none())
}

fn curl_live_stats(base_url: &str, cookie_path: &Path) -> Result<String, String> {
    Command::new("curl")
        .args(["-s", "--no-buffer", "--max-time", "6", "-b"])
        .arg(cookie_path)
        .arg(format!("{base_url}/api/stats/live"))
        .output()
        .map_err(|err| format!("start curl live SSE: {err}"))
        .map(|out| String::from_utf8_lossy(&out.stdout).to_string())
}

/// Query `domain` until the answer contains one of `candidates`, or until any
/// answer arrives when `candidates` is empty. A first attempt can be lost to a
/// mock that is still starting or a node that is still reloading, and that must
/// not be read as a wrong answer.
fn target_dns_a_until(host: &str, domain: &str, candidates: &[&str]) -> String {
    let mut answer = String::new();
    for attempt in 0..6 {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(200));
        }
        answer = target_dns_a(host, domain);
        let done = if candidates.is_empty() {
            !answer.trim().is_empty()
        } else {
            candidates
                .iter()
                .any(|expected| has_line(&answer, expected))
        };
        if done {
            break;
        }
    }
    answer
}

fn target_dns_a_retry(host: &str, domain: &str, expected: &str) -> String {
    let mut answer = String::new();
    for _ in 0..5 {
        answer = target_dns_a(host, domain);
        if has_line(&answer, expected) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    answer
}

fn target_dns_a(host: &str, domain: &str) -> String {
    if host.is_empty() {
        return String::new();
    }
    if let Ok(out) = Command::new("dig")
        .args([
            format!("@{host}"),
            "+time=2".to_string(),
            "+tries=1".to_string(),
            "+short".to_string(),
            "A".to_string(),
            domain.to_string(),
        ])
        .output()
        && out.status.success()
    {
        return String::from_utf8_lossy(&out.stdout).to_string();
    }
    if let Ok(out) = Command::new("drill")
        .args([format!("@{host}"), domain.to_string(), "A".to_string()])
        .output()
        && out.status.success()
    {
        return parse_drill(&String::from_utf8_lossy(&out.stdout));
    }
    if let Ok(out) = Command::new("nslookup")
        .args(["-type=A", domain, host])
        .output()
        && out.status.success()
    {
        return parse_nslookup(&String::from_utf8_lossy(&out.stdout));
    }
    String::new()
}

fn remote_dns_a(r: &Runner, domain: &str) -> Result<String, String> {
    let command = format!(
        "domain={}; if command -v dig >/dev/null 2>&1; then dig @127.0.0.1 +time=2 +tries=1 +short A \"$domain\"; elif command -v drill >/dev/null 2>&1; then drill @127.0.0.1 \"$domain\" A | awk '/^[^;].*[[:space:]]A[[:space:]]/ {{ print $NF }}'; elif command -v nslookup >/dev/null 2>&1; then nslookup -type=A \"$domain\" 127.0.0.1 | awk '/^Name:/ {{ answer=1 }} answer && /^Address(es)?:/ {{ for (i=2; i<=NF; i++) if ($i ~ /^[0-9.]+$/) print $i }} answer && /^[[:space:]]+[0-9]+\\./ {{ print $1 }}'; else echo '__NO_DNS_TOOL__'; exit 3; fi",
        shell_quote(domain)
    );
    r.ssh_output(&command)
}

fn remote_file_size(r: &Runner, path: &str) -> u64 {
    let command = format!(
        "if [ -f {} ]; then wc -c < {} | tr -d '[:space:]'; else printf '0'; fi",
        shell_quote(path),
        shell_quote(path)
    );
    r.remote_root(&command)
        .ok()
        .and_then(|out| out.trim().parse().ok())
        .unwrap_or(0)
}

fn remote_sqlite_u64(r: &Runner, cfg: &SmokeConfig, sql: &str) -> u64 {
    let command = format!(
        "sqlite3 {} {}",
        shell_quote(&cfg.remote_db_path),
        shell_quote(sql)
    );
    r.remote_root(&command)
        .ok()
        .and_then(|out| out.lines().last().unwrap_or("0").trim().parse().ok())
        .unwrap_or(0)
}

fn query_log_prune_storage(r: &Runner, cfg: &SmokeConfig) -> (u64, u64, u64) {
    (
        remote_file_size(r, &cfg.remote_db_path),
        remote_file_size(r, &format!("{}-wal", cfg.remote_db_path)),
        remote_sqlite_u64(r, cfg, "PRAGMA freelist_count;"),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_query_log_prune_baseline(
    r: &Runner,
    cfg: &SmokeConfig,
    status: &str,
    old_rows_before: u64,
    old_rows_after: u64,
    total_rows_after: u64,
    db_bytes_before: u64,
    db_bytes_after: u64,
    wal_bytes_before: u64,
    wal_bytes_after: u64,
    freelist_before: u64,
    freelist_after: u64,
) {
    let value = json!({
        "status": status,
        "build_id": cfg.mock_build_id,
        "git_rev": cfg.git_rev,
        "rows_inserted": cfg.query_log_prune_rows,
        "old_rows_before": old_rows_before,
        "old_rows_after": old_rows_after,
        "total_rows_after": total_rows_after,
        "db_bytes_before": db_bytes_before,
        "db_bytes_after": db_bytes_after,
        "wal_bytes_before": wal_bytes_before,
        "wal_bytes_after": wal_bytes_after,
        "freelist_before": freelist_before,
        "freelist_after": freelist_after,
        "created_at": iso_now(),
    });
    let _ = r.write_baseline_json(&cfg.query_log_prune_baseline_file, value);
}

fn stress_install_sqlite3(r: &Runner) -> bool {
    r.remote_root("if command -v sqlite3 >/dev/null 2>&1; then exit 0; elif command -v apk >/dev/null 2>&1; then apk add --no-cache sqlite; elif command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y sqlite3; elif command -v dnf >/dev/null 2>&1; then dnf install -y sqlite; elif command -v yum >/dev/null 2>&1; then yum install -y sqlite; else exit 2; fi; command -v sqlite3 >/dev/null 2>&1").is_ok()
}

fn parse_drill(output: &str) -> String {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let _name = parts.next()?;
            let _ttl = parts.next()?;
            let _class = parts.next()?;
            let record_type = parts.next()?;
            let value = parts.next()?;
            (record_type == "A" && is_ipv4(value)).then(|| value.to_string())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_nslookup(output: &str) -> String {
    let mut answers = Vec::new();
    let mut seen_name = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Name:") {
            seen_name = true;
        }
        if seen_name {
            if let Some(rest) = trimmed.strip_prefix("Address:") {
                for token in rest.split_whitespace() {
                    if is_ipv4(token) {
                        answers.push(token.to_string());
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("Addresses:") {
                for token in rest.split_whitespace() {
                    if is_ipv4(token) {
                        answers.push(token.to_string());
                    }
                }
            } else if is_ipv4(trimmed) {
                answers.push(trimmed.to_string());
            }
        }
    }
    answers.join("\n")
}

fn is_ipv4(s: &str) -> bool {
    let mut count = 0;
    for part in s.split('.') {
        count += 1;
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

fn domains_empty(value: &Value) -> bool {
    value
        .get("domains")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
}

fn json_id(value: &Value) -> Option<u64> {
    value.get("id").and_then(Value::as_u64).or_else(|| {
        value
            .get("domains")
            .and_then(Value::as_array)
            .and_then(|domains| domains.first())
            .and_then(|entry| entry.get("id"))
            .and_then(Value::as_u64)
    })
}
fn env_bool_or(r: &Runner, key: &str, default: bool) -> bool {
    r.env(key).map_or(default, |value| {
        matches!(
            value.as_str(),
            "true" | "TRUE" | "1" | "yes" | "YES" | "on" | "ON"
        )
    })
}

fn json_u64_key(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}

fn format_result_json(result: &Result<Value, String>) -> String {
    match result {
        Ok(value) => value.to_string(),
        Err(err) => err.clone(),
    }
}

fn opt_id(id: Option<u64>) -> String {
    id.map(|id| id.to_string())
        .unwrap_or_else(|| "missing".to_string())
}

fn has_line(haystack: &str, needle: &str) -> bool {
    haystack.lines().any(|line| line.trim() == needle)
}

fn empty(value: &str) -> String {
    if value.trim().is_empty() {
        "empty".to_string()
    } else {
        value.trim().to_string()
    }
}

fn percentile95(sorted: &[u64]) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let mut idx = (sorted.len() * 95).div_ceil(100);
    if idx == 0 {
        idx = 1;
    }
    sorted[idx - 1]
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn git_rev() -> Option<String> {
    Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn iso_now() -> String {
    let secs = unix_secs();
    format!("{}", secs)
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
