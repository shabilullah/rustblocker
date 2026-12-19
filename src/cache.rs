//! TTL-aware cache for upstream DNS answers.
//!
//! Without it every client query costs an upstream round trip, so a resolver
//! that has just been corrected upstream keeps answering from its own view of
//! the zone until the client asks again. Entries expire on the record TTLs the
//! upstream returned (RFC 1035 §3.2.1 for positive answers, RFC 2308 §5 for
//! negative ones), and a hit reports the TTL that is left, not the one that was
//! stored.
//!
//! Policy checks (rewrites, allowlist, blocklist) run before the cache in
//! `DnsBlockerHandler`, so list edits still take effect on the next query; the
//! cache only ever short-circuits the upstream leg.
//!
//! Negatives are cached only when they carry the zone SOA that gives them their
//! TTL. A negative without one is not a cacheable statement about the zone
//! (RFC 2308 §2.2) and is usually a stale or filtered answer from an
//! intermediate resolver, so [`ResponseCache::insert`] refuses it and the
//! forwarder treats it as an upstream failure instead of a result.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{Record, RecordType};
use parking_lot::Mutex;

/// EDNS option code carrying an RFC 8914 extended DNS error.
const EDE_OPTION_CODE: u16 = 15;
/// Extended DNS error codes that mark a negative as a deliberate policy
/// decision rather than a cacheable statement about the zone.
const EDE_BLOCKED: u16 = 15;
const EDE_CENSORED: u16 = 16;
const EDE_FILTERED: u16 = 17;

/// Upper bound on how long a positive answer may be reused, so a zone that
/// publishes a week-long TTL cannot pin a stale address in front of clients.
const MAX_POSITIVE_TTL_SECS: u32 = 86_400;
/// Upper bound on negative reuse. RFC 2308 §5 allows the SOA minimum; filtering
/// resolvers routinely publish much larger values, and a wrong negative is more
/// disruptive than a repeated lookup.
const MAX_NEGATIVE_TTL_SECS: u32 = 3_600;
/// Shards keep the single mutex out of the hot path under concurrent queries.
const SHARDS: usize = 16;
const ENTRIES_PER_SHARD: usize = 512;

/// Cache identity: the question, plus whether the client asked for DNSSEC
/// records.
///
/// The DO bit belongs in the key because it changes what the answer contains:
/// RFC 4035 §3.2.1 forbids sending RRSIG records to a client that did not set
/// DO, so an answer fetched for a validating client cannot be replayed to a
/// plain one. EDNS payload size stays out of the key: it is applied per client
/// after the lookup.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CacheKey {
    name: String,
    record_type: u16,
    class: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
}

impl CacheKey {
    /// `name` must already be normalized (lowercase, no trailing dot).
    pub fn new(
        name: &str,
        record_type: RecordType,
        class: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
    ) -> Self {
        Self {
            name: name.to_string(),
            record_type: u16::from(record_type),
            class,
            dnssec_ok,
            checking_disabled,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub insertions: u64,
    pub evictions: u64,
    pub uncacheable: u64,
}

impl CacheStats {
    /// Share of lookups served from the cache, in whole percent.
    pub fn hit_ratio_pct(&self) -> u64 {
        let lookups = self.hits.saturating_add(self.misses);
        if lookups == 0 {
            return 0;
        }
        self.hits.saturating_mul(100) / lookups
    }
}

struct CacheEntry {
    message: Message,
    inserted: Instant,
    ttl: Duration,
    /// Value of the cache clock when this entry was last read; the oldest entry
    /// in a full shard is the one evicted.
    last_used: u64,
}

#[derive(Default)]
struct Shard {
    entries: HashMap<CacheKey, CacheEntry>,
}

/// Sharded TTL cache for forwarded responses.
///
/// Eviction is approximate LRU: on overflow the entry with the oldest
/// `last_used` stamp is dropped. An exact LRU order would need a linked list per
/// shard, and with 512 entries per shard the scan only runs when a shard is
/// full.
pub struct ResponseCache {
    shards: Vec<Mutex<Shard>>,
    clock: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    insertions: AtomicU64,
    evictions: AtomicU64,
    uncacheable: AtomicU64,
    entries_per_shard: usize,
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new(ENTRIES_PER_SHARD)
    }
}

impl ResponseCache {
    pub fn new(entries_per_shard: usize) -> Self {
        let entries_per_shard = entries_per_shard.max(1);
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            clock: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            insertions: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            uncacheable: AtomicU64::new(0),
            entries_per_shard,
        }
    }

    /// Look up `key`, returning the stored answer with its TTLs reduced by the
    /// time it spent in the cache. Expired entries are dropped on the way out.
    pub fn get(&self, key: &CacheKey) -> Option<Message> {
        let shard = &self.shards[shard_index(key)];
        let mut shard = shard.lock();
        let now = Instant::now();
        let Some(entry) = shard.entries.get_mut(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let elapsed = now.saturating_duration_since(entry.inserted);
        if elapsed >= entry.ttl {
            shard.entries.remove(key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        entry.last_used = self.tick();
        let message = age_message(&entry.message, elapsed.as_secs() as u32);
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(message)
    }

    /// Store `message` for `key`. Returns false when the answer carries no
    /// usable TTL: a response without one cannot be replayed without inventing
    /// freshness, and a negative without its SOA is not cacheable at all.
    pub fn insert(&self, key: CacheKey, message: &Message) -> bool {
        let Some(ttl) = cache_ttl(message) else {
            self.uncacheable.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let shard = &self.shards[shard_index(&key)];
        let mut shard = shard.lock();
        let now = Instant::now();
        if shard.entries.len() >= self.entries_per_shard && !shard.entries.contains_key(&key) {
            shard
                .entries
                .retain(|_, entry| now.saturating_duration_since(entry.inserted) < entry.ttl);
        }
        if shard.entries.len() >= self.entries_per_shard
            && !shard.entries.contains_key(&key)
            && let Some(oldest) = shard
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
        {
            shard.entries.remove(&oldest);
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        let entry = CacheEntry {
            message: message.clone(),
            inserted: now,
            ttl,
            last_used: self.tick(),
        };
        shard.entries.insert(key, entry);
        self.insertions.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Drop every entry, returning how many were removed.
    pub fn flush(&self) -> usize {
        let mut flushed = 0;
        for shard in &self.shards {
            let mut shard = shard.lock();
            flushed += shard.entries.len();
            shard.entries.clear();
        }
        flushed
    }

    pub fn stats(&self) -> CacheStats {
        let entries = self
            .shards
            .iter()
            .map(|shard| shard.lock().entries.len())
            .sum();
        CacheStats {
            entries,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            insertions: self.insertions.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            uncacheable: self.uncacheable.load(Ordering::Relaxed),
        }
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }
}

fn shard_index(key: &CacheKey) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    (hasher.finish() % SHARDS as u64) as usize
}

/// Rebuild `message` with every record TTL reduced by `elapsed` seconds.
fn age_message(message: &Message, elapsed: u32) -> Message {
    let mut aged = message.clone();
    if elapsed == 0 {
        return aged;
    }
    for record in aged
        .answers
        .iter_mut()
        .chain(aged.authorities.iter_mut())
        .chain(aged.additionals.iter_mut())
    {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
    aged
}

/// TTL this response may be reused for, or `None` when it must not be cached.
pub fn cache_ttl(message: &Message) -> Option<Duration> {
    match message.metadata.response_code {
        // Truncated answers are partial by definition.
        _ if message.metadata.truncation => None,
        ResponseCode::NoError if !message.answers.is_empty() => {
            let ttl = message
                .answers
                .iter()
                .filter(|record| record.record_type() != RecordType::OPT)
                .map(|record| record.ttl)
                .min()?;
            if ttl == 0 {
                return None;
            }
            Some(Duration::from_secs(u64::from(
                ttl.min(MAX_POSITIVE_TTL_SECS),
            )))
        }
        // NODATA and NXDOMAIN: RFC 2308 §5 takes the TTL from the SOA the
        // negative carries, capped by the SOA record's own TTL.
        ResponseCode::NoError | ResponseCode::NXDomain => {
            let soa = negative_soa(message)?;
            let ttl = soa.ttl.min(soa_minimum(soa).unwrap_or(u32::MAX));
            if ttl == 0 {
                return None;
            }
            Some(Duration::from_secs(u64::from(
                ttl.min(MAX_NEGATIVE_TTL_SECS),
            )))
        }
        // SERVFAIL, REFUSED and the rest are transient upstream state.
        _ => None,
    }
}

/// True when the response is a negative answer that no upstream could have
/// cached, and that the forwarder should not treat as a result.
///
/// RFC 2308 §2.2: an NXDOMAIN or NODATA without an SOA cannot be cached by any
/// resolver in the path, because nothing carries its TTL. In practice such a
/// reply comes from a resolver holding an expired or filtered negative, and
/// racing it against upstreams that do answer would let the emptiest answer win
/// — a LAN resolver that answers NODATA in a millisecond beats a public
/// resolver that answers with addresses in five.
///
/// An RFC 8914 extended error of Blocked, Censored or Filtered is a deliberate
/// policy answer and is accepted even without the SOA.
pub fn is_unusable_negative(message: &Message) -> bool {
    let negative = message.metadata.response_code == ResponseCode::NXDomain
        || (message.metadata.response_code == ResponseCode::NoError && message.answers.is_empty());
    if !negative {
        return false;
    }
    if negative_soa(message).is_some() {
        return false;
    }
    !has_filtering_ede(message)
}

fn negative_soa(message: &Message) -> Option<&Record> {
    message
        .authorities
        .iter()
        .find(|record| record.record_type() == RecordType::SOA)
}

/// RFC 2308 §3: the MINIMUM field is the last 20 bytes of the SOA rdata, and the
/// negative TTL is the smaller of it and the SOA record's TTL.
fn soa_minimum(record: &Record) -> Option<u32> {
    let hickory_proto::rr::RData::SOA(soa) = &record.data else {
        return None;
    };
    Some(soa.minimum)
}

fn has_filtering_ede(message: &Message) -> bool {
    let Some(edns) = message.edns.as_ref() else {
        return false;
    };
    edns.options().options.iter().any(|(code, option)| {
        if u16::from(*code) != EDE_OPTION_CODE {
            return false;
        }
        let EdnsOption::Unknown(_, data) = option else {
            return false;
        };
        let Some(info_code) = data
            .get(..2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
        else {
            return false;
        };
        matches!(info_code, EDE_BLOCKED | EDE_CENSORED | EDE_FILTERED)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, Query};
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::{A, SOA};
    use std::net::Ipv4Addr;

    fn record(name: &str, ttl: u32, data: hickory_proto::rr::RData) -> Record {
        Record::from_rdata(Name::from_ascii(format!("{name}.")).unwrap(), ttl, data)
    }

    fn soa(ttl: u32, minimum: u32) -> Record {
        record(
            "example.com",
            ttl,
            hickory_proto::rr::RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com.").unwrap(),
                Name::from_ascii("hostmaster.example.com.").unwrap(),
                1,
                3600,
                600,
                604_800,
                minimum,
            )),
        )
    }

    fn response(code: ResponseCode) -> Message {
        let mut message = Message::response(1, hickory_proto::op::OpCode::Query);
        message.metadata.response_code = code;
        message
    }

    fn a_response(ttl: u32) -> Message {
        let mut message = response(ResponseCode::NoError);
        message.answers.push(record(
            "example.com",
            ttl,
            hickory_proto::rr::RData::A(A::from(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        message
    }

    #[test]
    fn positive_ttl_is_the_smallest_answer_ttl() {
        let mut message = a_response(300);
        message.answers.push(record(
            "example.com",
            60,
            hickory_proto::rr::RData::A(A::from(Ipv4Addr::new(192, 0, 2, 2))),
        ));
        assert_eq!(cache_ttl(&message), Some(Duration::from_secs(60)));
    }

    #[test]
    fn positive_ttl_is_capped() {
        assert_eq!(
            cache_ttl(&a_response(u32::MAX)),
            Some(Duration::from_secs(u64::from(MAX_POSITIVE_TTL_SECS)))
        );
    }

    #[test]
    fn negative_ttl_comes_from_the_soa_minimum() {
        let mut message = response(ResponseCode::NXDomain);
        message.authorities.push(soa(1800, 300));
        assert_eq!(cache_ttl(&message), Some(Duration::from_secs(300)));
    }

    #[test]
    fn negative_ttl_is_capped_by_the_soa_record_ttl() {
        let mut message = response(ResponseCode::NXDomain);
        message.authorities.push(soa(120, 3600));
        assert_eq!(cache_ttl(&message), Some(Duration::from_secs(120)));
    }

    #[test]
    fn negative_ttl_is_capped_by_the_negative_maximum() {
        let mut message = response(ResponseCode::NXDomain);
        message.authorities.push(soa(86_400, 86_400));
        assert_eq!(
            cache_ttl(&message),
            Some(Duration::from_secs(u64::from(MAX_NEGATIVE_TTL_SECS)))
        );
    }

    #[test]
    fn nodata_without_soa_is_not_cacheable() {
        assert_eq!(cache_ttl(&response(ResponseCode::NoError)), None);
    }

    #[test]
    fn transient_and_truncated_responses_are_not_cacheable() {
        assert_eq!(cache_ttl(&response(ResponseCode::ServFail)), None);
        assert_eq!(cache_ttl(&response(ResponseCode::Refused)), None);
        let mut truncated = a_response(300);
        truncated.metadata.truncation = true;
        assert_eq!(cache_ttl(&truncated), None);
    }

    #[test]
    fn negatives_without_soa_are_unusable() {
        assert!(is_unusable_negative(&response(ResponseCode::NoError)));
        assert!(is_unusable_negative(&response(ResponseCode::NXDomain)));
    }

    #[test]
    fn negatives_with_soa_or_filtering_ede_are_usable() {
        let mut with_soa = response(ResponseCode::NXDomain);
        with_soa.authorities.push(soa(300, 300));
        assert!(!is_unusable_negative(&with_soa));

        let mut with_ede = response(ResponseCode::NXDomain);
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(
            EDE_OPTION_CODE,
            EDE_FILTERED.to_be_bytes().to_vec(),
        ));
        with_ede.edns = Some(edns);
        assert!(!is_unusable_negative(&with_ede));
    }

    #[test]
    fn positive_answers_are_never_unusable_negatives() {
        assert!(!is_unusable_negative(&a_response(300)));
    }

    #[test]
    fn zero_ttl_responses_are_not_cacheable() {
        assert_eq!(cache_ttl(&a_response(0)), None);
        let mut negative = response(ResponseCode::NXDomain);
        negative.authorities.push(soa(300, 0));
        assert_eq!(cache_ttl(&negative), None);
    }

    #[test]
    fn stored_answers_are_replayed_with_reduced_ttls() {
        let cache = ResponseCache::default();
        let key = CacheKey::new("example.com", RecordType::A, 1, false, false);
        assert!(cache.insert(key.clone(), &a_response(300)));

        let hit = cache.get(&key).expect("cache hit");
        let ttl = hit.answers[0].ttl;
        assert!(ttl <= 300, "ttl must not grow, got {ttl}");
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn ageing_reduces_every_record_ttl_by_the_elapsed_time() {
        let mut message = a_response(300);
        message.authorities.push(soa(600, 60));
        message.additionals.push(record(
            "ns.example.com",
            900,
            hickory_proto::rr::RData::A(A::from(Ipv4Addr::new(192, 0, 2, 9))),
        ));

        let aged = age_message(&message, 45);
        assert_eq!(aged.answers[0].ttl, 255);
        assert_eq!(aged.authorities[0].ttl, 555);
        assert_eq!(aged.additionals[0].ttl, 855);
        assert_eq!(
            age_message(&message, 0).answers[0].ttl,
            300,
            "no time passed means no change"
        );
        assert_eq!(
            age_message(&message, 10_000).answers[0].ttl,
            0,
            "an aged-out record cannot underflow"
        );
    }

    #[test]
    fn uncacheable_responses_are_not_stored() {
        let cache = ResponseCache::default();
        let key = CacheKey::new("example.com", RecordType::A, 1, false, false);
        assert!(!cache.insert(key.clone(), &response(ResponseCode::NXDomain)));
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().uncacheable, 1);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn keys_are_per_question_and_flush_empties_the_store() {
        let cache = ResponseCache::default();
        let a = CacheKey::new("example.com", RecordType::A, 1, false, false);
        let aaaa = CacheKey::new("example.com", RecordType::AAAA, 1, false, false);
        assert!(cache.insert(a.clone(), &a_response(300)));
        assert!(cache.insert(aaaa.clone(), &a_response(300)));
        assert!(cache.get(&aaaa).is_some());

        assert_eq!(cache.flush(), 2);
        assert!(cache.get(&a).is_none());
        assert_eq!(cache.stats().entries, 0);
    }

    #[test]
    fn shards_evict_oldest_entries_instead_of_growing() {
        let cache = ResponseCache::new(4);
        let inserted = SHARDS * 8;
        for index in 0..inserted {
            let key = CacheKey::new(
                &format!("host{index}.example.com"),
                RecordType::A,
                1,
                false,
                false,
            );
            assert!(cache.insert(key, &a_response(300)));
        }
        let stats = cache.stats();
        assert!(
            stats.entries <= SHARDS * 4,
            "the store must stay bounded, got {} entries",
            stats.entries
        );
        assert_eq!(
            stats.evictions,
            (inserted - stats.entries) as u64,
            "every entry that did not fit must be counted as an eviction"
        );
        assert_eq!(stats.insertions, inserted as u64);
    }

    #[test]
    fn full_shard_purges_expired_entries_before_evicting_live_ones() {
        let cache = ResponseCache::new(1);
        let expired = CacheKey::new("expired.example.com", RecordType::A, 1, false, false);
        let fresh = CacheKey::new("fresh.example.com", RecordType::A, 1, false, false);
        let shard = shard_index(&expired);
        assert!(cache.insert(expired.clone(), &a_response(1)));
        // Pick a second key that hashes into the same shard.
        let mut candidate = fresh;
        for i in 0..10_000 {
            let next = CacheKey::new(
                &format!("fresh-{i}.example.com"),
                RecordType::A,
                1,
                false,
                false,
            );
            if shard_index(&next) == shard {
                candidate = next;
                break;
            }
        }
        assert_eq!(shard_index(&candidate), shard);
        // Backdate the first entry past its TTL.
        cache.shards[shard]
            .lock()
            .entries
            .get_mut(&expired)
            .unwrap()
            .inserted = Instant::now() - Duration::from_secs(5);

        assert!(cache.insert(candidate.clone(), &a_response(300)));
        assert_eq!(cache.stats().evictions, 0);
        assert!(cache.get(&candidate).is_some());
    }

    #[test]
    fn hit_ratio_reports_whole_percent() {
        let stats = CacheStats {
            hits: 3,
            misses: 1,
            ..CacheStats::default()
        };
        assert_eq!(stats.hit_ratio_pct(), 75);
        assert_eq!(CacheStats::default().hit_ratio_pct(), 0);
    }

    #[test]
    fn cache_key_carries_the_question_and_dnssec_bits() {
        let plain = CacheKey::new("example.com", RecordType::A, 1, false, false);
        assert_eq!(plain.name(), "example.com");
        assert_eq!(plain.record_type, 1);
        assert_eq!(plain.class, 1);
        assert_ne!(
            plain,
            CacheKey::new("example.com", RecordType::A, 1, true, false),
            "a validating client's answer must not be replayed to a plain one"
        );
        assert_ne!(
            plain,
            CacheKey::new("example.com", RecordType::A, 1, false, true),
            "a CD=1 client's answer must not be replayed to a CD=0 client"
        );
    }

    #[test]
    fn query_messages_are_not_treated_as_answers() {
        let mut message = Message::query();
        message.queries.push(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        assert_eq!(cache_ttl(&message), None);
    }
}
