//! End-to-end handler tests covering the full DNS pipeline:
//! blocklist (exact + wildcard), allowlist bypass, rewrite, precedence,
//! non-IN class refusal, and the wildcard/bare-domain boundary.
//!
//! Each test calls `handle_request` directly with a `MockResponseHandler`
//! that captures the response code and answer/authority counts — no socket
//! I/O, no port races, no real DNS upstream. Determinism is guaranteed.

mod common;

use common::{
    MockResponseHandler, make_handler, make_handler_forwarding_to, make_request,
    make_request_with_class, make_request_with_edns, make_request_without_edns,
};
use hickory_net::runtime::TokioTime;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_server::server::RequestHandler;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;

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

// --- Forwarding path: EDNS buffer handling (audit A07) ---

/// What the fake upstream saw on the last query it received.
#[derive(Clone, Copy, Debug)]
struct UpstreamView {
    edns_payload: Option<u16>,
    dnssec_ok: bool,
}

/// Bind a fake upstream on an ephemeral port. It answers every query with a
/// ~680 byte TXT RRset, which is larger than a 512 byte client buffer but well
/// under the 1232 bytes the forwarder should be asking with. Like a real
/// resolver it truncates when the request's advertised buffer cannot hold the
/// answer, so a forwarder that forwards the client's small buffer would relay
/// TC=1 and never see the records.
async fn spawn_txt_upstream() -> (SocketAddr, Arc<Mutex<Option<UpstreamView>>>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind fake upstream");
    let address = socket.local_addr().expect("fake upstream address");
    let seen = Arc::new(Mutex::new(None));
    let seen_task = seen.clone();

    tokio::spawn(async move {
        let mut buf = vec![0_u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(request) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let edns_payload = request.edns.as_ref().map(|edns| edns.max_payload());
            let dnssec_ok = request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok);
            *seen_task.lock() = Some(UpstreamView {
                edns_payload,
                dnssec_ok,
            });

            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.metadata.recursion_desired = request.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            for query in request.queries.iter() {
                response.queries.push(query.clone());
            }
            let name = response
                .queries
                .first()
                .map(|query| query.name().clone())
                .unwrap_or_else(Name::root);
            // 240 byte records on purpose: three of them fill a 512 byte reply
            // to within two bytes, which is exactly the case where an emitter
            // that writes them all leaves no room for the OPT.
            for index in 0..3 {
                response.answers.push(Record::from_rdata(
                    name.clone(),
                    60,
                    RData::TXT(TXT::new(vec![format!("{index}{}", "x".repeat(227))])),
                ));
            }
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_version(0).set_max_payload(1232);
            response.edns = Some(edns);

            let full = response.to_vec().expect("encode fake answer");
            let advertised = edns_payload.unwrap_or(512);
            let wire = if advertised < full.len() as u16 {
                response.answers.clear();
                response.metadata.truncation = true;
                response.to_vec().expect("encode truncated answer")
            } else {
                full
            };
            let _ = socket.send_to(&wire, peer).await;
        }
    });

    (address, seen)
}

/// What the client saw, measured from the exact bytes hickory encoded.
struct ForwardOutcome {
    truncated: bool,
    answers: usize,
    opt: Option<u16>,
    len: usize,
}

async fn forward_probe(
    handler: &rustblocker::handler::DnsBlockerHandler,
    request: hickory_server::server::Request,
) -> ForwardOutcome {
    let mock = MockResponseHandler::new();
    let _ = handler
        .handle_request::<_, TokioTime>(&request, mock.clone())
        .await;
    let len = mock.raw().len();
    let message = mock.message();
    ForwardOutcome {
        truncated: message.metadata.truncation,
        answers: message.answers.len(),
        opt: message.edns.as_ref().map(|edns| edns.max_payload()),
        len,
    }
}

#[tokio::test]
async fn forwarded_big_answer_is_truncated_for_a_small_client_buffer() {
    let (upstream, seen) = spawn_txt_upstream().await;
    let (handler, _) = make_handler_forwarding_to(upstream, &[], &[], &[]);

    // Client advertises 512 bytes: it must get TC=1 within 512 bytes, with its
    // OPT intact, and the upstream must still have been asked with our own 1232
    // byte buffer.
    let outcome = forward_probe(
        &handler,
        make_request_with_edns("big.example.com", RecordType::TXT, 0, 512, false),
    )
    .await;
    assert!(
        outcome.truncated,
        "a 680 byte answer cannot fit a 512 byte buffer"
    );
    assert!(
        outcome.answers < 3,
        "the full RRset cannot fit: {} records",
        outcome.answers
    );
    assert!(
        outcome.len <= 512,
        "reply must stay within the advertised buffer"
    );
    assert_eq!(
        outcome.opt,
        Some(512),
        "a truncated reply still carries the OPT RFC 6891 §6.1.1 requires"
    );
    let view = seen.lock().expect("upstream was queried");
    assert_eq!(
        view.edns_payload,
        Some(1232),
        "upstream must be asked with our buffer, not the client's"
    );
    assert!(!view.dnssec_ok, "DO is not set when the client did not ask");
}

#[tokio::test]
async fn forwarded_big_answer_survives_a_large_client_buffer() {
    let (upstream, seen) = spawn_txt_upstream().await;
    let (handler, _) = make_handler_forwarding_to(upstream, &[], &[], &[]);

    let outcome = forward_probe(
        &handler,
        make_request_with_edns("big.example.com", RecordType::TXT, 0, 1232, true),
    )
    .await;
    assert!(!outcome.truncated, "680 bytes fit a 1232 byte buffer");
    assert_eq!(outcome.answers, 3, "the whole RRset arrives");
    assert!(
        outcome.len > 512,
        "answer is genuinely larger than 512 bytes"
    );
    assert_eq!(outcome.opt, Some(1232));
    let view = seen.lock().expect("upstream was queried");
    assert_eq!(view.edns_payload, Some(1232));
    assert!(view.dnssec_ok, "DO is forwarded upstream");
}

#[tokio::test]
async fn no_edns_client_gets_no_opt_and_a_512_cap() {
    let (upstream, seen) = spawn_txt_upstream().await;
    let (handler, _) = make_handler_forwarding_to(upstream, &[], &[], &[]);

    let outcome = forward_probe(
        &handler,
        make_request_without_edns("big.example.com", RecordType::TXT),
    )
    .await;
    assert!(
        outcome.truncated,
        "RFC 1035 caps a no-EDNS reply at 512 bytes"
    );
    assert!(outcome.len <= 512);
    assert_eq!(outcome.opt, None, "no OPT may be sent to a no-EDNS client");
    let view = seen.lock().expect("upstream was queried");
    assert_eq!(
        view.edns_payload,
        Some(1232),
        "even a no-EDNS client is resolved with our 1232 byte query"
    );
    assert!(!view.dnssec_ok);
}
