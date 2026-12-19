//! Mock upstream resolver used by the `mock-deploy` proof.
//!
//! The deployed node is probed through its own DNS port, so the upstreams it
//! forwards to have to be reachable *from the node*. This responder runs on the
//! node next to the deployed binary and is pointed at over loopback.
//!
//! It exists to reproduce the upstream shapes the forwarder has to survive:
//!
//! * `--role bad` answers the probe names with a negative that carries no zone
//!   SOA — the shape a LAN router or a filtering resolver emits when it holds a
//!   stale or blocked negative. It answers immediately, so it wins every race
//!   against a slower, honest upstream.
//! * `--role good` answers the same names correctly, but only after
//!   `--delay-ms`, so a race against `bad` is decided by the answer, not by
//!   who replies first.
//!
//! Every other name is proxied to `--proxy`, so the node keeps resolving for
//! the seconds the proof holds its upstream list.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const DNS_HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_SOA: u16 = 6;
const CLASS_IN: u16 = 1;
const FLAG_QR_RD_RA: u16 = 0x8180;
const RCODE_NXDOMAIN: u16 = 3;
/// TTL the mock publishes for positive and negative answers.
const MOCK_TTL: u32 = 300;
/// SOA MINIMUM, the value that bounds negative caching (RFC 2308 §5).
const MOCK_SOA_MINIMUM: u32 = 300;
/// How long the proxy path waits for the real upstream before giving up.
const PROXY_TIMEOUT: Duration = Duration::from_secs(2);
/// Distinct address per query for the probe name, so a reply that repeats the
/// previous address can only have come from a cache rather than from here.
fn positive_address(count: u64) -> [u8; 4] {
    [192, 0, 2, (1 + (count - 1) % 250) as u8]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Bad,
    Good,
}

pub struct Options {
    listen: SocketAddr,
    proxy: Option<SocketAddr>,
    role: Role,
    tag: String,
    delay: Duration,
}

impl Options {
    pub fn parse(args: Vec<String>) -> Result<Self, String> {
        let mut listen = None;
        let mut proxy = None;
        let mut role = None;
        let mut tag = None;
        let mut delay_ms = 40_u64;
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .ok_or_else(|| format!("missing value for {flag}"))
            };
            match flag.as_str() {
                "--listen" => {
                    listen = Some(parse_socket_addr(&value()?)?);
                }
                "--proxy" => {
                    proxy = Some(parse_socket_addr(&value()?)?);
                }
                "--role" => {
                    role = Some(match value()?.as_str() {
                        "bad" => Role::Bad,
                        "good" => Role::Good,
                        other => return Err(format!("unknown role: {other}")),
                    });
                }
                "--tag" => tag = Some(value()?),
                "--delay-ms" => {
                    delay_ms = value()?
                        .parse()
                        .map_err(|err| format!("invalid --delay-ms: {err}"))?;
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Self {
            listen: listen.ok_or("--listen is required")?,
            proxy,
            role: role.ok_or("--role is required")?,
            tag: tag.ok_or("--tag is required")?,
            delay: Duration::from_millis(delay_ms),
        })
    }

    fn name(&self, prefix: &str) -> String {
        format!("{prefix}.{}.rustblocker.test", self.tag)
    }
}

pub fn run(args: Vec<String>) -> Result<(), String> {
    let options = Options::parse(args)?;
    let positive = options.name("mock-positive");
    let nxdomain_with_soa = options.name("mock-nx-soa");
    let nxdomain_without_soa = options.name("mock-nx-noso");
    println!(
        "mock-upstream listening on {} role={} tag={} proxy={:?}",
        options.listen,
        if options.role == Role::Bad {
            "bad"
        } else {
            "good"
        },
        options.tag,
        options.proxy,
    );

    let socket =
        UdpSocket::bind(options.listen).map_err(|err| format!("bind {}: {err}", options.listen))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|err| format!("set read timeout: {err}"))?;

    // Counts only the probe name: every other question is proxied, and real
    // clients query the node throughout the proof, so a counter of all traffic
    // would depend on whatever the LAN happened to ask.
    let positive_queries = AtomicU64::new(0);
    let mut buf = vec![0_u8; 4096];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err) => return Err(format!("receive query: {err}")),
        };
        let request = &buf[..len];
        let Some(question) = Question::parse(request) else {
            continue;
        };
        // Only the class a resolver serves; anything else is ignored rather
        // than answered with invented data.
        if question.class != CLASS_IN {
            continue;
        }
        let reply = if question.name == positive {
            let count = positive_queries.fetch_add(1, Ordering::Relaxed) + 1;
            match options.role {
                // A positive answer that loses the race unless the negative from
                // `bad` is rejected first.
                Role::Good => {
                    std::thread::sleep(options.delay);
                    Some(if question.record_type == TYPE_A {
                        positive_reply(request, &question, count)
                    } else {
                        // The name exists but has no data of this type: NODATA
                        // with the zone SOA (RFC 2308 §2.2).
                        negative_reply(request, &question, 0, true)
                    })
                }
                Role::Bad => Some(negative_reply(request, &question, RCODE_NXDOMAIN, false)),
            }
        } else if question.name == nxdomain_with_soa {
            // Both roles answer this one correctly: a negative that names its
            // zone is a legitimate answer and must pass through unchanged.
            if options.role == Role::Good {
                std::thread::sleep(options.delay);
            }
            Some(negative_reply(request, &question, RCODE_NXDOMAIN, true))
        } else if question.name == nxdomain_without_soa {
            match options.role {
                Role::Bad => Some(negative_reply(request, &question, RCODE_NXDOMAIN, false)),
                Role::Good => {
                    std::thread::sleep(options.delay);
                    Some(negative_reply(request, &question, RCODE_NXDOMAIN, true))
                }
            }
        } else {
            None
        };

        let sent = match reply {
            Some(reply) => socket.send_to(&reply, peer),
            None => match proxy_query(request, options.proxy) {
                Some(reply) => socket.send_to(&reply, peer),
                None => continue,
            },
        };
        if let Err(err) = sent {
            eprintln!("mock-upstream: send to {peer}: {err}");
        }
    }
}

/// Forward `request` to the configured proxy and return its reply, so the node
/// under test keeps answering real names while the proof owns its upstreams.
///
/// The query goes out on a socket of its own bound to `0.0.0.0`: the listening
/// socket is bound to loopback, and a loopback source address cannot reach an
/// upstream resolver.
fn proxy_query(request: &[u8], proxy: Option<SocketAddr>) -> Option<Vec<u8>> {
    let proxy = proxy?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(PROXY_TIMEOUT)).ok()?;
    socket.send_to(request, proxy).ok()?;
    let mut buf = vec![0_u8; 4096];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    buf.truncate(len);
    Some(buf)
}

struct Question {
    name: String,
    record_type: u16,
    class: u16,
    /// Offset just past the question section, so the reply can echo it verbatim.
    end: usize,
}

impl Question {
    fn parse(request: &[u8]) -> Option<Self> {
        if request.len() < DNS_HEADER_LEN {
            return None;
        }
        let qdcount = u16::from_be_bytes([request[4], request[5]]);
        if qdcount != 1 {
            return None;
        }
        let (name, offset) = read_name(request, DNS_HEADER_LEN)?;
        let end = offset + 4;
        if end > request.len() {
            return None;
        }
        Some(Self {
            name,
            record_type: u16::from_be_bytes([request[offset], request[offset + 1]]),
            class: u16::from_be_bytes([request[offset + 2], request[offset + 3]]),
            end,
        })
    }
}

/// Decode a (possibly compressed) name, returning it lowercased with no
/// trailing dot plus the offset that follows it.
fn read_name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start;
    let mut next = start;
    let mut jumped = false;
    let mut hops = 0;
    loop {
        let length = *message.get(offset)? as usize;
        if length == 0 {
            if !jumped {
                next = offset + 1;
            }
            break;
        }
        if length & 0xc0 == 0xc0 {
            let pointer = ((length & 0x3f) << 8) | usize::from(*message.get(offset + 1)?);
            if !jumped {
                next = offset + 2;
            }
            jumped = true;
            hops += 1;
            if hops > 8 {
                return None;
            }
            offset = pointer;
            continue;
        }
        let label = message.get(offset + 1..offset + 1 + length)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        offset += 1 + length;
    }
    Some((labels.join("."), next))
}

fn reply_header(request: &[u8], rcode: u16, answers: u16, authorities: u16) -> Vec<u8> {
    let mut reply = Vec::with_capacity(512);
    reply.extend_from_slice(&request[0..2]);
    reply.extend_from_slice(&(FLAG_QR_RD_RA | rcode).to_be_bytes());
    reply.extend_from_slice(&1_u16.to_be_bytes());
    reply.extend_from_slice(&answers.to_be_bytes());
    reply.extend_from_slice(&authorities.to_be_bytes());
    reply.extend_from_slice(&0_u16.to_be_bytes());
    reply
}

fn positive_reply(request: &[u8], question: &Question, count: u64) -> Vec<u8> {
    let mut reply = reply_header(request, 0, 1, 0);
    reply.extend_from_slice(&request[DNS_HEADER_LEN..question.end]);
    push_record(&mut reply, TYPE_A, MOCK_TTL, &positive_address(count));
    reply
}

/// Empty answer for the question, with the zone SOA only when `with_soa` is
/// set. The SOA-less shape is what a stale or filtered resolver returns; the
/// forwarder must not treat it as a result.
fn negative_reply(request: &[u8], question: &Question, rcode: u16, with_soa: bool) -> Vec<u8> {
    let mut reply = reply_header(request, rcode, 0, u16::from(with_soa));
    reply.extend_from_slice(&request[DNS_HEADER_LEN..question.end]);
    if with_soa {
        let mut rdata = Vec::with_capacity(64);
        rdata.extend_from_slice(&encode_name("ns.rustblocker.test"));
        rdata.extend_from_slice(&encode_name("hostmaster.rustblocker.test"));
        rdata.extend_from_slice(&1_u32.to_be_bytes());
        rdata.extend_from_slice(&3600_u32.to_be_bytes());
        rdata.extend_from_slice(&600_u32.to_be_bytes());
        rdata.extend_from_slice(&604_800_u32.to_be_bytes());
        rdata.extend_from_slice(&MOCK_SOA_MINIMUM.to_be_bytes());
        push_record(&mut reply, TYPE_SOA, MOCK_TTL, &rdata);
    }
    reply
}

/// Append one record whose owner name is a pointer to the question at offset 12.
fn push_record(reply: &mut Vec<u8>, record_type: u16, ttl: u32, rdata: &[u8]) {
    reply.extend_from_slice(&0xc00c_u16.to_be_bytes());
    reply.extend_from_slice(&record_type.to_be_bytes());
    reply.extend_from_slice(&CLASS_IN.to_be_bytes());
    reply.extend_from_slice(&ttl.to_be_bytes());
    reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    reply.extend_from_slice(rdata);
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(name.len() + 1);
    for label in name.split('.') {
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

fn parse_socket_addr(value: &str) -> Result<SocketAddr, String> {
    value
        .to_socket_addrs()
        .map_err(|err| format!("invalid address {value}: {err}"))?
        .next()
        .ok_or_else(|| format!("address {value} resolved to nothing"))
}

/// Serve a local file over HTTP/1.1, re-reading it on every request so
/// mock-deploy can swap list contents between refreshes.
pub fn serve_file(args: Vec<String>) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let mut listen = None;
    let mut file = None;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--listen" => listen = Some(parse_socket_addr(&value()?)?),
            "--file" => file = Some(value()?),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let listen = listen.ok_or("--listen is required")?;
    let file = file.ok_or("--file is required")?;
    let listener = TcpListener::bind(listen).map_err(|err| format!("bind {listen}: {err}"))?;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let mut req_buf = [0_u8; 1024];
        let _ = stream.read(&mut req_buf);
        match std::fs::read(&file) {
            Ok(body) => {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
            }
            Err(_) => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(name: &str, record_type: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        packet.extend_from_slice(&encode_name(name));
        packet.extend_from_slice(&record_type.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet
    }

    #[test]
    fn parses_the_question_and_echoes_it() {
        let request = request("Mock-Positive.Run.RustBlocker.Test", TYPE_A);
        let question = Question::parse(&request).expect("question");
        assert_eq!(question.name, "mock-positive.run.rustblocker.test");
        assert_eq!(question.record_type, TYPE_A);
        assert_eq!(question.end, request.len());

        let reply = positive_reply(&request, &question, 1);
        assert_eq!(&reply[0..2], &request[0..2], "the query id is echoed");
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1, "one answer");
        assert_eq!(
            &reply[DNS_HEADER_LEN..question.end],
            &request[DNS_HEADER_LEN..]
        );
        assert_eq!(&reply[reply.len() - 4..], &positive_address(1));
    }

    #[test]
    fn every_query_answers_with_a_distinct_address() {
        let request = request("mock-positive.run.rustblocker.test", TYPE_A);
        let question = Question::parse(&request).expect("question");
        let address = |count| {
            let reply = positive_reply(&request, &question, count);
            let rdata = question.end + 12;
            reply[rdata..rdata + 4].to_vec()
        };
        assert_ne!(address(1), address(2));
        assert_ne!(address(2), address(3));
        assert_eq!(address(251), address(1), "the address space wraps");
    }

    #[test]
    fn only_the_soa_carrying_negative_names_its_zone() {
        let request = request("mock-nx-noso.run.rustblocker.test", TYPE_A);
        let question = Question::parse(&request).expect("question");

        let without_soa = negative_reply(&request, &question, RCODE_NXDOMAIN, false);
        assert_eq!(
            u16::from_be_bytes([without_soa[2], without_soa[3]]) & 0xf,
            RCODE_NXDOMAIN
        );
        assert_eq!(u16::from_be_bytes([without_soa[8], without_soa[9]]), 0);

        let with_soa = negative_reply(&request, &question, RCODE_NXDOMAIN, true);
        assert_eq!(u16::from_be_bytes([with_soa[8], with_soa[9]]), 1);
        let (owner, offset) = read_name(&with_soa, question.end).expect("soa owner");
        assert_eq!(owner, "mock-nx-noso.run.rustblocker.test");
        assert_eq!(
            u16::from_be_bytes([with_soa[offset], with_soa[offset + 1]]),
            TYPE_SOA
        );
        let minimum = &with_soa[with_soa.len() - 4..];
        assert_eq!(minimum, &MOCK_SOA_MINIMUM.to_be_bytes());
    }

    #[test]
    fn options_require_listen_role_and_tag() {
        assert!(Options::parse(vec!["--listen".to_string(), "127.0.0.1:1".to_string()]).is_err());
        assert!(
            Options::parse(vec![
                "--listen".to_string(),
                "127.0.0.1:1".to_string(),
                "--role".to_string(),
                "sideways".to_string(),
                "--tag".to_string(),
                "t".to_string(),
            ])
            .is_err()
        );
        let parsed = Options::parse(vec![
            "--listen".to_string(),
            "127.0.0.1:1".to_string(),
            "--role".to_string(),
            "good".to_string(),
            "--tag".to_string(),
            "t".to_string(),
            "--proxy".to_string(),
            "1.1.1.1:53".to_string(),
            "--delay-ms".to_string(),
            "5".to_string(),
        ])
        .expect("options");
        assert_eq!(
            parsed.name("mock-positive"),
            "mock-positive.t.rustblocker.test"
        );
        assert!(parsed.proxy.is_some());
    }

    #[test]
    fn the_bad_role_never_waits() {
        // The race only means something if the dishonest upstream always
        // replies first; a delay on that role would hide the bug it proves.
        assert_eq!(
            Options::parse(vec![
                "--listen".to_string(),
                "127.0.0.1:1".to_string(),
                "--role".to_string(),
                "bad".to_string(),
                "--tag".to_string(),
                "t".to_string(),
            ])
            .expect("options")
            .role,
            Role::Bad
        );
    }
}
