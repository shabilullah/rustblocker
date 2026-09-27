//! End-to-end handler tests covering the full DNS pipeline:
//! blocklist (exact + wildcard), allowlist bypass, rewrite, precedence,
//! non-IN class refusal, and the wildcard/bare-domain boundary.
//!
//! Each test calls `handle_request` directly with a `MockResponseHandler`
//! that captures the response code and answer/authority counts — no socket
//! I/O, no port races, no real DNS upstream. Determinism is guaranteed.

mod common;

use common::{
    MockResponseHandler, make_handler, make_request, make_request_with_class,
    make_request_with_edns,
};
use hickory_net::runtime::TokioTime;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_server::server::RequestHandler;

/// Drive the handler: send a query, return (response_code, answer_count,
/// authority_count). The mock is Arc-backed, so passing a clone into
/// `handle_request` leaves `mock` readable through the shared Arc.
async fn query(
    handler: &rustblocker::handler::DnsBlockerHandler,
    domain: &str,
    qtype: RecordType,
) -> (ResponseCode, u16, u16) {
    let req = make_request(domain, qtype);
    let mock = MockResponseHandler::new();
    let _ = handler
        .handle_request::<_, TokioTime>(&req, mock.clone())
        .await;
    (
        mock.response_code(),
        mock.answer_count(),
        mock.authority_count(),
    )
}

#[tokio::test]
async fn overload_returns_servfail_and_increments_rejected() {
    let (handler, _) = make_handler(&[], &[], &[]);
    let mut permits = Vec::new();
    for _ in 0..handler.max_in_flight() {
        permits.push(handler.concurrency().try_acquire().expect("permit"));
    }
    let before = handler.rejected_count();
    let (rcode, answers, _) = query(&handler, "overload.example", RecordType::A).await;
    assert_eq!(rcode, ResponseCode::ServFail);
    assert_eq!(answers, 0);
    assert_eq!(handler.rejected_count(), before + 1);
    drop(permits);
}

// --- Blocklist: exact match ---

#[tokio::test]
async fn blocklist_exact_match_returns_nxdomain() {
    let (handler, _) = make_handler(&["ads.example.com"], &[], &[]);
    let (rcode, answers, authorities) = query(&handler, "ads.example.com", RecordType::A).await;
    assert_eq!(rcode, ResponseCode::NXDomain, "blocked => NXDOMAIN");
    assert_eq!(answers, 0, "NXDOMAIN has no answer records");
    assert_eq!(authorities, 1, "NXDOMAIN includes negative-cache SOA");
}

#[tokio::test]
async fn blocklist_response_includes_blocked_ede() {
    let (handler, _) = make_handler(&["ads.example.com"], &[], &[]);
    let req = make_request("ads.example.com", RecordType::A);
    let mock = MockResponseHandler::new();
    let _ = handler
        .handle_request::<_, TokioTime>(&req, mock.clone())
        .await;
    let message = mock.message();
    assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
    assert!(!message.metadata.authoritative);
    let soa = message
        .all_sections()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("blocked NXDOMAIN must include SOA");
    assert_eq!(soa.ttl, 60);
    let RData::SOA(soa) = &soa.data else {
        unreachable!("SOA record has SOA data")
    };
    assert_eq!(soa.mname, Name::from_ascii("localhost.").unwrap());
    assert_eq!(
        soa.rname,
        Name::from_ascii("hostmaster.localhost.").unwrap()
    );
    assert_eq!(soa.minimum, 60);
    assert_eq!(
        message
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15))),
        Some(&EdnsOption::Unknown(15, 15_u16.to_be_bytes().to_vec()))
    );
}

#[tokio::test]
async fn non_in_classes_are_refused_locally() {
    let (handler, _) = make_handler(&["ads.example.com"], &[], &[]);
    // CHAOS identity probes, a CHAOS query for a blocked name (must not take
    // the NXDOMAIN/SOA path), and a non-IN class for a normal name.
    let cases = [
        ("version.bind", DNSClass::CH),
        ("id.server", DNSClass::CH),
        ("version.server", DNSClass::CH),
        ("hostname.bind", DNSClass::CH),
        ("ads.example.com", DNSClass::CH),
        ("example.com", DNSClass::HS),
    ];
    for (name, class) in cases {
        let req = make_request_with_class(name, RecordType::TXT, class);
        let mock = MockResponseHandler::new();
        let _ = handler
            .handle_request::<_, TokioTime>(&req, mock.clone())
            .await;
        let message = mock.message();
        assert_eq!(
            message.metadata.response_code,
            ResponseCode::Refused,
            "{name} class {class} must be refused locally"
        );
        assert_eq!(
            mock.answer_count(),
            0,
            "{name} class {class} must not disclose any record"
        );
        assert_eq!(
            mock.authority_count(),
            0,
            "{name} class {class} must not carry authority records"
        );
    }
}

#[tokio::test]
async fn blocklist_exact_does_not_match_unlisted() {
    let (handler, _) = make_handler(&["ads.example.com"], &[], &[]);
    // clean.example.com is not blocked; forwarder points at dead upstream
    // so this will SERVFAIL — but it must NOT be a sinkhole (answers=0).
    let (rcode, answers, _) = query(&handler, "clean.example.com", RecordType::A).await;
    assert_ne!(
        (rcode, answers),
        (ResponseCode::NoError, 1),
        "unlisted domain must not get a sinkhole answer"
    );
}

// --- Blocklist: wildcard ---

#[tokio::test]
async fn blocklist_wildcard_returns_nxdomain_for_subdomain() {
    let (handler, _) = make_handler(&["*.shopee.com"], &[], &[]);
    for sub in ["phys.shopee.com", "id.shopee.com", "api.id.shopee.com"] {
        let (rcode, answers, _) = query(&handler, sub, RecordType::A).await;
        assert_eq!(rcode, ResponseCode::NXDomain, "{sub}: blocked => NXDOMAIN");
        assert_eq!(answers, 0, "{sub}: NXDOMAIN has no answer records");
    }
}

#[tokio::test]
async fn blocklist_returns_nxdomain_for_https_queries() {
    let (handler, _) = make_handler(&["tags.example.com"], &[], &[]);
    let (rcode, answers, _) = query(&handler, "tags.example.com", RecordType::HTTPS).await;
    assert_eq!(rcode, ResponseCode::NXDomain);
    assert_eq!(answers, 0);
}

#[tokio::test]
async fn blocklist_wildcard_does_not_match_bare_domain() {
    let (handler, _) = make_handler(&["*.shopee.com"], &[], &[]);
    // shopee.com itself is NOT matched by *.shopee.com — it must not sinkhole.
    let (rcode, answers, _) = query(&handler, "shopee.com", RecordType::A).await;
    assert_ne!(
        (rcode, answers),
        (ResponseCode::NoError, 1),
        "bare domain must not be sinkholed by wildcard"
    );
}

// --- Allowlist bypass ---

#[tokio::test]
async fn allowlist_bypasses_blocklist() {
    let (handler, query_log) = make_handler(&["ads.example.com"], &["ads.example.com"], &[]);
    // Domain in both lists: allowlist wins and forwards to upstream (dead
    // upstream -> SERVFAIL), but stats record the runtime action as allowed.
    let (rcode, answers, _) = query(&handler, "ads.example.com", RecordType::A).await;
    assert_ne!(
        (rcode, answers),
        (ResponseCode::NoError, 1),
        "allowlisted domain must not be sinkholed"
    );
    assert_eq!(
        query_log.counters(),
        (1, 0, 1, 0, 0),
        "allowlist hit must be counted as allowed, not forwarded"
    );
}

#[tokio::test]
async fn allowlist_wildcard_bypasses_blocklist_wildcard() {
    let (handler, query_log) = make_handler(&["*.shopee.com"], &["*.shopee.com"], &[]);
    for sub in ["phys.shopee.com", "id.shopee.com", "api.id.shopee.com"] {
        let (rcode, answers, _) = query(&handler, sub, RecordType::A).await;
        assert_ne!(
            (rcode, answers),
            (ResponseCode::NoError, 1),
            "{sub}: allowlist wildcard must bypass blocklist wildcard"
        );
    }
    assert_eq!(
        query_log.counters(),
        (3, 0, 3, 0, 0),
        "allowlist wildcard hits must be counted as allowed, not forwarded"
    );
}

// --- Rewrite ---

#[tokio::test]
async fn rewrite_returns_custom_ipv4() {
    let (handler, _) = make_handler(
        &[],
        &[],
        &[("custom.example.com", Some("192.0.2.123"), None)],
    );
    let (rcode, answers, _) = query(&handler, "custom.example.com", RecordType::A).await;
    assert_eq!(rcode, ResponseCode::NoError, "rewrite => NoError");
    assert_eq!(answers, 1, "one rewritten A record");
}

#[tokio::test]
async fn rewrite_takes_precedence_over_blocklist() {
    // Rewrite is checked first (handler.rs step 1), before block/allow.
    let (handler, _) = make_handler(
        &["custom.example.com"],
        &[],
        &[("custom.example.com", Some("192.0.2.1"), None)],
    );
    let (rcode, answers, _) = query(&handler, "custom.example.com", RecordType::A).await;
    assert_eq!(
        rcode,
        ResponseCode::NoError,
        "rewrite should respond, not sinkhole"
    );
    assert_eq!(answers, 1, "rewritten A record, not 0.0.0.0 sinkhole");
    // Note: both rewrite and sinkhole return 1 A record; the difference is the
    // IP value. A full assertion on the IP would require parsing the wire bytes,
    // which the MockResponseHandler retains. For now, the behavior contract
    // (rewrite responds with NoError + 1 answer, not a sinkhole) is verified.
}

// --- Precedence: allowlist wins over blocklist ---

#[tokio::test]
async fn allowlist_wins_over_blocklist_for_same_domain() {
    // Same exact domain in both: allowlist short-circuits before blocklist.
    let (handler, query_log) =
        make_handler(&["tracker.example.com"], &["tracker.example.com"], &[]);
    let (rcode, answers, _) = query(&handler, "tracker.example.com", RecordType::A).await;
    // Allowlist -> forwarded to dead upstream -> SERVFAIL (not sinkhole).
    assert_ne!(
        (rcode, answers),
        (ResponseCode::NoError, 1),
        "allowlist must win over blocklist"
    );
    assert_eq!(
        query_log.counters(),
        (1, 0, 1, 0, 0),
        "allowlist precedence must record an allowed action"
    );
}

// --- EDNS version negotiation (RFC 6891 §6.1.3) ---

#[tokio::test]
async fn edns_version_above_zero_is_answered_badvers() {
    // example.com is neither blocked nor rewritten: without the guard the query
    // would be forwarded and the verdict would depend on the upstream's own
    // EDNS version handling (Cloudflare answers normally, Quad9 answers
    // BADVERS) instead of ours.
    for version in [1_u8, 7] {
        let (handler, _) = make_handler(&[], &[], &[]);
        let req = make_request_with_edns("example.com", RecordType::A, version, 1232, false);
        let mock = MockResponseHandler::new();
        let _ = handler
            .handle_request::<_, TokioTime>(&req, mock.clone())
            .await;
        let message = mock.message();
        // hickory decodes wire rcode 16 back as `BADSIG` (the TSIG alias of the
        // same value), so compare the numeric rcode, not the variant.
        let code = message.metadata.response_code;
        assert_eq!(
            (u16::from(code.high()) << 4) | u16::from(code.low()),
            16,
            "OPT version {version} must be answered BADVERS"
        );
        assert_eq!(mock.answer_count(), 0, "BADVERS carries no answers");
        let edns = message.edns.as_ref().expect("BADVERS requires an OPT RR");
        assert_eq!(edns.version(), 0, "advertised version must be 0");
        assert_eq!(edns.rcode_high(), 1, "high half of the rcode 16");
        assert_eq!(edns.max_payload(), 1232, "client payload is echoed");
    }
}

#[tokio::test]
async fn edns_version_zero_still_takes_the_normal_path() {
    let (handler, _) = make_handler(&["ads.example.com"], &[], &[]);
    let req = make_request_with_edns("ads.example.com", RecordType::A, 0, 1232, false);
    let mock = MockResponseHandler::new();
    let _ = handler
        .handle_request::<_, TokioTime>(&req, mock.clone())
        .await;
    let message = mock.message();
    assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(message.edns.as_ref().map(|edns| edns.version()), Some(0));
}

#[tokio::test]
async fn local_responses_echo_the_request_opt() {
    // RFC 6891 §6.1.1: locally generated responses must carry an OPT RR too.
    let (handler, _) = make_handler(
        &["ads.example.com"],
        &[],
        &[("custom.example.com", Some("192.0.2.123"), None)],
    );

    // Rewrite answer, sinkhole NXDOMAIN, and non-IN refusal each echo the OPT
    // (version 0) and copy the DO bit back (RFC 6891 §6.2.6).
    let in_class = [
        ("custom.example.com", RecordType::A, ResponseCode::NoError),
        ("ads.example.com", RecordType::A, ResponseCode::NXDomain),
    ];
    for (name, qtype, expected) in in_class {
        let req = make_request_with_edns(name, qtype, 0, 1232, true);
        let mock = MockResponseHandler::new();
        let _ = handler
            .handle_request::<_, TokioTime>(&req, mock.clone())
            .await;
        let message = mock.message();
        assert_eq!(message.metadata.response_code, expected, "{name} rcode");
        let edns = message
            .edns
            .as_ref()
            .unwrap_or_else(|| panic!("{name} must echo an OPT RR"));
        assert_eq!(edns.version(), 0, "{name}: echoed version must be 0");
        assert!(edns.flags().dnssec_ok, "{name}: DO bit must be copied");
    }

    let req = make_request_with_class("version.bind", RecordType::TXT, DNSClass::CH);
    let mock = MockResponseHandler::new();
    let _ = handler
        .handle_request::<_, TokioTime>(&req, mock.clone())
        .await;
    assert_eq!(mock.response_code(), ResponseCode::Refused);
    let message = mock.message();
    assert_eq!(
        message.edns.as_ref().map(|edns| edns.version()),
        Some(0),
        "REFUSED must echo an OPT with version 0"
    );
}
