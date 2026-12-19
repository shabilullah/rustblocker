use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hickory_proto::rr::RecordType;
use serde::Serialize;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, warn};

use crate::db::DbPool;

/// The action taken for a DNS query.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum QueryAction {
    Allowed,
    Blocked,
    Rewritten,
    Forwarded,
}

impl std::fmt::Display for QueryAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryAction::Allowed => write!(f, "allowed"),
            QueryAction::Blocked => write!(f, "blocked"),
            QueryAction::Rewritten => write!(f, "rewritten"),
            QueryAction::Forwarded => write!(f, "forwarded"),
        }
    }
}

/// A single DNS query log entry sent from the handler to the background writer.
#[derive(Debug, Clone)]
pub struct QueryEntry {
    pub client_ip: IpAddr,
    pub domain: String,
    pub query_type: RecordType,
    pub action: QueryAction,
    pub resolver: Option<String>,
    pub latency_us: Option<u64>,
}

/// Aggregate stats returned by the API.
#[derive(Debug, Serialize)]
pub struct StatsSummary {
    pub total_queries: u64,
    pub blocked: u64,
    pub allowed: u64,
    pub rewritten: u64,
    pub forwarded: u64,
    pub top_clients: Vec<ClientCount>,
    pub top_blocked_domains: Vec<DomainCount>,
    pub upstream_stats: Vec<UpstreamStats>,
}

#[derive(Debug, Serialize)]
pub struct ClientCount {
    pub ip: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct UpstreamStats {
    pub resolver: String,
    pub count: u64,
    pub avg_latency_us: u64,
    pub min_latency_us: u64,
    pub max_latency_us: u64,
}

#[derive(Debug, Serialize)]
pub struct QueryTrendPoint {
    pub timestamp: i64,
    pub total: u64,
    pub blocked: u64,
    pub forwarded: u64,
}

/// Lightweight query log entry for the API.
#[derive(Debug, Serialize)]
pub struct QueryLogEntry {
    pub id: i64,
    pub timestamp: String,
    pub client_ip: String,
    pub domain: String,
    pub query_type: String,
    pub action: String,
    pub resolver: Option<String>,
    pub latency_us: Option<u64>,
}

/// Serializable entry for SSE live streaming.
#[derive(Debug, Clone, Serialize)]
pub struct LiveQuery {
    pub client_ip: String,
    pub domain: String,
    pub query_type: String,
    pub action: String,
    pub resolver: Option<String>,
    pub latency_us: Option<u64>,
}

/// Thread-safe query log with atomic counters and a background batch writer.
pub struct QueryLog {
    total: AtomicU64,
    blocked: AtomicU64,
    allowed: AtomicU64,
    rewritten: AtomicU64,
    forwarded: AtomicU64,
    tx: mpsc::Sender<QueryEntry>,
    live_tx: broadcast::Sender<LiveQuery>,
    retention_days: Arc<AtomicU64>,
}

const BATCH_SIZE: usize = 100;
const FLUSH_INTERVAL_MS: u64 = 1000;
const PRUNE_INTERVAL_SECS: u64 = 5;
const VACUUM_AFTER_DELETED_ROWS: usize = 1_000;

impl QueryLog {
    /// Create a new QueryLog and spawn the background writer task.
    pub fn new(
        pool: DbPool,
        retention: Arc<AtomicU64>,
    ) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<QueryEntry>(4096);
        let (live_tx, _) = broadcast::channel::<LiveQuery>(256);

        let log = Arc::new(Self {
            total: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            rewritten: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            tx,
            live_tx,
            retention_days: retention.clone(),
        });

        let handle = tokio::spawn(Self::writer_task(pool, rx, retention));

        (log, handle)
    }

    /// Subscribe to the live query stream for SSE.
    pub fn subscribe(&self) -> broadcast::Receiver<LiveQuery> {
        self.live_tx.subscribe()
    }

    /// Record a single query. Non-blocking on the hot-path.
    pub fn record(&self, entry: QueryEntry) {
        self.total.fetch_add(1, Ordering::Relaxed);
        match entry.action {
            QueryAction::Blocked => self.blocked.fetch_add(1, Ordering::Relaxed),
            QueryAction::Allowed => self.allowed.fetch_add(1, Ordering::Relaxed),
            QueryAction::Rewritten => self.rewritten.fetch_add(1, Ordering::Relaxed),
            QueryAction::Forwarded => self.forwarded.fetch_add(1, Ordering::Relaxed),
        };

        // Avoid per-query string allocation when nobody is watching the live SSE feed.
        if self.live_tx.receiver_count() > 0 {
            let live = LiveQuery {
                client_ip: entry.client_ip.to_string(),
                domain: entry.domain.clone(),
                query_type: entry.query_type.to_string(),
                action: entry.action.to_string(),
                resolver: entry.resolver.clone(),
                latency_us: entry.latency_us,
            };
            let _ = self.live_tx.send(live);
        }

        if self.tx.try_send(entry).is_err() {
            debug!("QueryLog channel full, dropping entry");
        }
    }

    /// Real-time aggregate counters from atomics.
    pub fn counters(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.total.load(Ordering::Relaxed),
            self.blocked.load(Ordering::Relaxed),
            self.allowed.load(Ordering::Relaxed),
            self.rewritten.load(Ordering::Relaxed),
            self.forwarded.load(Ordering::Relaxed),
        )
    }

    /// Update retention days (hot-reloaded from the web API).
    pub fn set_retention(&self, days: u64) {
        self.retention_days.store(days, Ordering::Relaxed);
    }

    pub fn retention_days(&self) -> u64 {
        self.retention_days.load(Ordering::Relaxed)
    }

    /// Background task: batch entries and flush to SQLite periodically.
    async fn writer_task(
        pool: DbPool,
        mut rx: mpsc::Receiver<QueryEntry>,
        retention: Arc<AtomicU64>,
    ) {
        let mut batch: Vec<QueryEntry> = Vec::with_capacity(BATCH_SIZE * 2);
        let mut interval =
            tokio::time::interval(tokio::time::Duration::from_millis(FLUSH_INTERVAL_MS));
        let mut last_prune: Option<std::time::Instant> = None;

        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Some(entry) => {
                            batch.push(entry);
                            if batch.len() >= BATCH_SIZE {
                                let should_prune = last_prune
                                    .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(PRUNE_INTERVAL_SECS));
                                Self::flush(&pool, &mut batch, retention.load(Ordering::Relaxed), should_prune).await;
                                if should_prune {
                                    last_prune = Some(std::time::Instant::now());
                                }
                            }
                        }
                        None => {
                            if !batch.is_empty() {
                                Self::flush(&pool, &mut batch, retention.load(Ordering::Relaxed), true).await;
                            }
                            debug!("QueryLog writer shutting down");
                            return;
                        }
                    }
                }
                _ = interval.tick() => {
                    if !batch.is_empty() {
                        let should_prune = last_prune
                            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(PRUNE_INTERVAL_SECS));
                        Self::flush(&pool, &mut batch, retention.load(Ordering::Relaxed), should_prune).await;
                        if should_prune {
                            last_prune = Some(std::time::Instant::now());
                        }
                    }
                }
            }
        }
    }

    /// Insert a batch into SQLite and optionally prune old records.
    async fn flush(
        pool: &DbPool,
        batch: &mut Vec<QueryEntry>,
        retention_days: u64,
        should_prune: bool,
    ) {
        if batch.is_empty() {
            return;
        }

        let pool = pool.clone();
        let entries = std::mem::take(batch);
        if let Err(e) = tokio::task::spawn_blocking(move || {
            Self::flush_entries_with_prune(&pool, entries, retention_days, should_prune);
        })
        .await
        {
            warn!("QueryLog flush task failed: {}", e);
        }
    }

    #[cfg(test)]
    fn flush_entries(pool: &DbPool, entries: Vec<QueryEntry>, retention_days: u64) {
        Self::flush_entries_with_prune(pool, entries, retention_days, true);
    }

    /// Backfill rollup tables from `query_log` when upgrading an existing DB
    /// whose rollup tables are still empty.
    pub fn backfill_rollups_if_needed(pool: &DbPool) {
        let conn = match pool.get() {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to get DB connection for rollup backfill: {}", e);
                return;
            }
        };
        let needs_backfill: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM query_log) AND NOT EXISTS(SELECT 1 FROM stats_hourly)",
                [],
                |row| row.get(0),
            )
            .unwrap_or(false);
        if !needs_backfill {
            return;
        }
        drop(conn);
        Self::rebuild_rollups(pool);
    }

    /// Rebuild all rollup tables from `query_log` in a single transaction.
    pub fn rebuild_rollups(pool: &DbPool) {
        let mut conn = match pool.get() {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to get DB connection for rollup rebuild: {}", e);
                return;
            }
        };
        let tx = match conn.transaction() {
            Ok(t) => t,
            Err(e) => {
                warn!("Failed to start rollup rebuild transaction: {}", e);
                return;
            }
        };
        let result = tx.execute_batch(
            "DELETE FROM stats_hourly;
             DELETE FROM stats_clients_daily;
             DELETE FROM stats_blocked_domains_daily;
             DELETE FROM stats_resolvers_daily;

             INSERT INTO stats_hourly (hour_unix, total, blocked, allowed, rewritten, forwarded)
             SELECT (unixepoch(timestamp) / 3600) * 3600,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN action = 'rewritten' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN action = 'forwarded' THEN 1 ELSE 0 END), 0)
             FROM query_log
             GROUP BY 1;

             INSERT INTO stats_clients_daily (day_unix, client_ip, count)
             SELECT (unixepoch(timestamp) / 86400) * 86400, client_ip, COUNT(*)
             FROM query_log
             GROUP BY 1, 2;

             INSERT INTO stats_blocked_domains_daily (day_unix, domain, count)
             SELECT (unixepoch(timestamp) / 86400) * 86400, domain, COUNT(*)
             FROM query_log
             WHERE action = 'blocked'
             GROUP BY 1, 2;

             INSERT INTO stats_resolvers_daily (day_unix, resolver, count, sum_latency_us, min_latency_us, max_latency_us, latency_count)
             SELECT (unixepoch(timestamp) / 86400) * 86400,
                    resolver,
                    COUNT(*),
                    COALESCE(SUM(latency_us), 0),
                    MIN(latency_us),
                    MAX(latency_us),
                    COUNT(latency_us)
             FROM query_log
             WHERE resolver IS NOT NULL AND resolver != ''
             GROUP BY 1, 2;",
        );
        match result {
            Ok(()) => {
                if let Err(e) = tx.commit() {
                    warn!("Failed to commit rollup rebuild: {}", e);
                }
            }
            Err(e) => {
                warn!("Failed to rebuild stats rollups: {}", e);
            }
        }
    }

    fn flush_entries_with_prune(
        pool: &DbPool,
        entries: Vec<QueryEntry>,
        retention_days: u64,
        should_prune: bool,
    ) {
        let conn = match pool.get() {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to get DB connection for query log: {}", e);
                return;
            }
        };

        let tx = match conn.unchecked_transaction() {
            Ok(t) => t,
            Err(e) => {
                warn!("Failed to start transaction for query log: {}", e);
                return;
            }
        };

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let hour_unix = (now_unix / 3600) * 3600;
        let day_unix = (now_unix / 86_400) * 86_400;

        let mut total_delta: i64 = 0;
        let mut blocked_delta: i64 = 0;
        let mut allowed_delta: i64 = 0;
        let mut rewritten_delta: i64 = 0;
        let mut forwarded_delta: i64 = 0;
        let mut client_counts: HashMap<String, i64> = HashMap::new();
        let mut blocked_counts: HashMap<String, i64> = HashMap::new();
        #[derive(Default)]
        struct ResolverAgg {
            count: i64,
            sum_us: i64,
            min_us: Option<i64>,
            max_us: Option<i64>,
            latency_count: i64,
        }
        let mut resolver_aggs: HashMap<String, ResolverAgg> = HashMap::new();

        match tx.prepare(
            "INSERT INTO query_log (timestamp, client_ip, domain, query_type, action, resolver, latency_us) VALUES (datetime(?1, 'unixepoch'), ?2, ?3, ?4, ?5, ?6, ?7)",
        ) {
            Ok(mut stmt) => {
                for entry in entries {
                    let action_str = entry.action.to_string();
                    let query_type_str = entry.query_type.to_string();
                    let ip_str = entry.client_ip.to_string();
                    if let Err(e) = stmt.execute(rusqlite::params![
                        now_unix,
                        ip_str,
                        entry.domain,
                        query_type_str,
                        action_str,
                        entry.resolver,
                        entry.latency_us
                    ]) {
                        warn!("Failed to insert query log entry: {}", e);
                        continue;
                    }
                    total_delta += 1;
                    match entry.action {
                        QueryAction::Blocked => {
                            blocked_delta += 1;
                            *blocked_counts.entry(entry.domain).or_default() += 1;
                        }
                        QueryAction::Allowed => allowed_delta += 1,
                        QueryAction::Rewritten => rewritten_delta += 1,
                        QueryAction::Forwarded => forwarded_delta += 1,
                    }
                    *client_counts.entry(ip_str).or_default() += 1;
                    if let Some(resolver) = entry.resolver
                        && !resolver.is_empty()
                    {
                        let agg = resolver_aggs.entry(resolver).or_default();
                        agg.count += 1;
                        if let Some(lat) = entry.latency_us {
                            let lat = lat as i64;
                            agg.sum_us = agg.sum_us.saturating_add(lat);
                            agg.latency_count += 1;
                            agg.min_us = Some(agg.min_us.map_or(lat, |m| m.min(lat)));
                            agg.max_us = Some(agg.max_us.map_or(lat, |m| m.max(lat)));
                        }
                    }
                }
            }
            Err(e) => {
                warn!("Failed to prepare query log insert: {}", e);
                return;
            }
        }

        if total_delta > 0 {
            if let Err(e) = tx.execute(
                "INSERT INTO stats_hourly (hour_unix, total, blocked, allowed, rewritten, forwarded)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(hour_unix) DO UPDATE SET
                     total = total + excluded.total,
                     blocked = blocked + excluded.blocked,
                     allowed = allowed + excluded.allowed,
                     rewritten = rewritten + excluded.rewritten,
                     forwarded = forwarded + excluded.forwarded",
                rusqlite::params![
                    hour_unix,
                    total_delta,
                    blocked_delta,
                    allowed_delta,
                    rewritten_delta,
                    forwarded_delta
                ],
            ) {
                warn!("Failed to update stats_hourly: {}", e);
            }

            if let Ok(mut stmt) = tx.prepare(
                "INSERT INTO stats_clients_daily (day_unix, client_ip, count)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(day_unix, client_ip) DO UPDATE SET count = count + excluded.count",
            ) {
                for (ip, count) in client_counts {
                    if let Err(e) = stmt.execute(rusqlite::params![day_unix, ip, count]) {
                        warn!("Failed to update stats_clients_daily: {}", e);
                    }
                }
            }

            if !blocked_counts.is_empty()
                && let Ok(mut stmt) = tx.prepare(
                    "INSERT INTO stats_blocked_domains_daily (day_unix, domain, count)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(day_unix, domain) DO UPDATE SET count = count + excluded.count",
                )
            {
                for (domain, count) in blocked_counts {
                    if let Err(e) = stmt.execute(rusqlite::params![day_unix, domain, count]) {
                        warn!("Failed to update stats_blocked_domains_daily: {}", e);
                    }
                }
            }

            if !resolver_aggs.is_empty()
                && let Ok(mut stmt) = tx.prepare(
                    "INSERT INTO stats_resolvers_daily (day_unix, resolver, count, sum_latency_us, min_latency_us, max_latency_us, latency_count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(day_unix, resolver) DO UPDATE SET
                         count = count + excluded.count,
                         sum_latency_us = sum_latency_us + excluded.sum_latency_us,
                         latency_count = latency_count + excluded.latency_count,
                         min_latency_us = CASE
                             WHEN stats_resolvers_daily.min_latency_us IS NULL THEN excluded.min_latency_us
                             WHEN excluded.min_latency_us IS NULL THEN stats_resolvers_daily.min_latency_us
                             ELSE MIN(stats_resolvers_daily.min_latency_us, excluded.min_latency_us)
                         END,
                         max_latency_us = CASE
                             WHEN stats_resolvers_daily.max_latency_us IS NULL THEN excluded.max_latency_us
                             WHEN excluded.max_latency_us IS NULL THEN stats_resolvers_daily.max_latency_us
                             ELSE MAX(stats_resolvers_daily.max_latency_us, excluded.max_latency_us)
                         END",
                )
            {
                for (resolver, agg) in resolver_aggs {
                    if let Err(e) = stmt.execute(rusqlite::params![
                        day_unix,
                        resolver,
                        agg.count,
                        agg.sum_us,
                        agg.min_us,
                        agg.max_us,
                        agg.latency_count
                    ]) {
                        warn!("Failed to update stats_resolvers_daily: {}", e);
                    }
                }
            }
        }

        if let Err(e) = tx.commit() {
            warn!("Failed to commit query log batch: {}", e);
        }

        if should_prune && retention_days > 0 {
            let cutoff_unix =
                now_unix.saturating_sub((retention_days as i64).saturating_mul(86_400));
            let cutoff_hour = (cutoff_unix / 3600) * 3600;
            let cutoff_day = (cutoff_unix / 86_400) * 86_400;
            let _ = conn.execute(
                "DELETE FROM stats_hourly WHERE hour_unix < ?1",
                rusqlite::params![cutoff_hour],
            );
            let _ = conn.execute(
                "DELETE FROM stats_clients_daily WHERE day_unix < ?1",
                rusqlite::params![cutoff_day],
            );
            let _ = conn.execute(
                "DELETE FROM stats_blocked_domains_daily WHERE day_unix < ?1",
                rusqlite::params![cutoff_day],
            );
            let _ = conn.execute(
                "DELETE FROM stats_resolvers_daily WHERE day_unix < ?1",
                rusqlite::params![cutoff_day],
            );
            match conn.execute(
                "DELETE FROM query_log WHERE timestamp < datetime('now', ?1)",
                rusqlite::params![format!("-{} days", retention_days)],
            ) {
                Ok(deleted) => Self::compact_after_delete(&conn, deleted),
                Err(e) => warn!("Failed to prune query log: {}", e),
            }
        }
    }

    fn compact_after_delete(conn: &rusqlite::Connection, deleted: usize) {
        if deleted == 0 {
            return;
        }

        if deleted >= VACUUM_AFTER_DELETED_ROWS
            && let Err(e) = conn.execute_batch("VACUUM")
        {
            warn!("Failed to vacuum query log storage after pruning: {}", e);
        }

        if let Err(e) = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)") {
            warn!("Failed to checkpoint query log WAL after pruning: {}", e);
        }
    }

    /// Get aggregate stats from the pre-aggregated rollup tables.
    pub fn get_stats(pool: &DbPool, limit: i64) -> StatsSummary {
        let conn = match pool.get() {
            Ok(c) => c,
            Err(_) => {
                return StatsSummary {
                    total_queries: 0,
                    blocked: 0,
                    allowed: 0,
                    rewritten: 0,
                    forwarded: 0,
                    top_clients: vec![],
                    top_blocked_domains: vec![],
                    upstream_stats: vec![],
                };
            }
        };

        let (total, blocked, allowed, rewritten, forwarded): (u64, u64, u64, u64, u64) = conn
            .query_row(
                "SELECT
                    COALESCE(SUM(total), 0),
                    COALESCE(SUM(blocked), 0),
                    COALESCE(SUM(allowed), 0),
                    COALESCE(SUM(rewritten), 0),
                    COALESCE(SUM(forwarded), 0)
                 FROM stats_hourly",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap_or((0, 0, 0, 0, 0));

        let top_clients: Vec<ClientCount> = match conn.prepare(
            "SELECT client_ip, SUM(count) as cnt FROM stats_clients_daily GROUP BY client_ip ORDER BY cnt DESC LIMIT ?1",
        ) {
            Ok(mut stmt) => stmt
                .query_map(rusqlite::params![limit], |row| {
                    Ok(ClientCount {
                        ip: row.get(0)?,
                        count: row.get(1)?,
                    })
                })
                .map(|rows| rows.filter_map(|r| r.ok()).collect())
                .unwrap_or_default(),
            Err(_) => vec![],
        };

        let top_blocked_domains: Vec<DomainCount> = match conn.prepare(
            "SELECT domain, SUM(count) as cnt FROM stats_blocked_domains_daily GROUP BY domain ORDER BY cnt DESC LIMIT ?1",
        ) {
            Ok(mut stmt) => stmt
                .query_map(rusqlite::params![limit], |row| {
                    Ok(DomainCount {
                        domain: row.get(0)?,
                        count: row.get(1)?,
                    })
                })
                .map(|rows| rows.filter_map(|r| r.ok()).collect())
                .unwrap_or_default(),
            Err(_) => vec![],
        };

        let upstream_stats: Vec<UpstreamStats> = match conn.prepare(
            "SELECT resolver,
                    SUM(count),
                    CASE WHEN SUM(latency_count) > 0
                         THEN CAST(SUM(sum_latency_us) / SUM(latency_count) AS INTEGER)
                         ELSE 0
                    END,
                    COALESCE(MIN(min_latency_us), 0),
                    COALESCE(MAX(max_latency_us), 0)
             FROM stats_resolvers_daily
             GROUP BY resolver
             ORDER BY SUM(count) DESC",
        ) {
            Ok(mut stmt) => stmt
                .query_map([], |row| {
                    Ok(UpstreamStats {
                        resolver: row.get(0)?,
                        count: row.get(1)?,
                        avg_latency_us: row.get(2)?,
                        min_latency_us: row.get(3)?,
                        max_latency_us: row.get(4)?,
                    })
                })
                .map(|rows| rows.filter_map(|r| r.ok()).collect())
                .unwrap_or_default(),
            Err(_) => vec![],
        };

        StatsSummary {
            total_queries: total,
            blocked,
            allowed,
            rewritten,
            forwarded,
            top_clients,
            top_blocked_domains,
            upstream_stats,
        }
    }

    /// Return 40 query-count buckets spanning the requested, retained history.
    pub fn get_query_trend(
        pool: &DbPool,
        end_unix: i64,
        requested_days: u64,
        retention_days: u64,
    ) -> Vec<QueryTrendPoint> {
        const POINTS: i64 = 40;
        const DAY_SECS: i64 = 86_400;

        let conn = match pool.get() {
            Ok(conn) => conn,
            Err(_) => return vec![],
        };
        let retained_start = if retention_days == 0 {
            conn.query_row("SELECT MIN(hour_unix) FROM stats_hourly", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .ok()
            .flatten()
            .unwrap_or(end_unix.saturating_sub(POINTS))
        } else {
            end_unix.saturating_sub((retention_days as i64).saturating_mul(DAY_SECS))
        };
        let requested_start = if requested_days == 0 {
            retained_start
        } else {
            end_unix.saturating_sub((requested_days as i64).saturating_mul(DAY_SECS))
        };
        let start_unix = requested_start.max(retained_start);
        let start_hour = (start_unix / 3600) * 3600;
        let span_secs = end_unix.saturating_sub(start_unix);
        let bucket_secs = (span_secs.saturating_add(POINTS - 1) / POINTS).max(1);
        let mut buckets = vec![(0_u64, 0_u64, 0_u64); POINTS as usize];

        if let Ok(mut stmt) = conn.prepare(
            "SELECT MIN(MAX(hour_unix - ?1, 0) / ?2, ?5),
                    COALESCE(SUM(total), 0),
                    COALESCE(SUM(blocked), 0),
                    COALESCE(SUM(forwarded), 0)
             FROM stats_hourly
             WHERE hour_unix >= ?4
               AND hour_unix <= ?3
             GROUP BY 1",
        ) && let Ok(rows) = stmt.query_map(
            rusqlite::params![start_unix, bucket_secs, end_unix, start_hour, POINTS - 1],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, u64>(1)?,
                    row.get::<_, u64>(2)?,
                    row.get::<_, u64>(3)?,
                ))
            },
        ) {
            for row in rows.filter_map(Result::ok) {
                let (bucket, total, blocked, forwarded) = row;
                if let Some(counts) = buckets.get_mut(bucket as usize) {
                    *counts = (total, blocked, forwarded);
                }
            }
        }

        buckets
            .into_iter()
            .enumerate()
            .map(|(index, counts)| QueryTrendPoint {
                timestamp: (start_unix + (index as i64 + 1) * bucket_secs).min(end_unix),
                total: counts.0,
                blocked: counts.1,
                forwarded: counts.2,
            })
            .collect()
    }

    /// Get recent query log entries (paginated).
    pub fn get_queries(pool: &DbPool, limit: i64, offset: i64) -> Vec<QueryLogEntry> {
        let conn = match pool.get() {
            Ok(c) => c,
            Err(_) => return vec![],
        };

        match conn.prepare(
            "SELECT id, timestamp, client_ip, domain, query_type, action, resolver, latency_us FROM query_log ORDER BY id DESC LIMIT ?1 OFFSET ?2",
        ) {
            Ok(mut stmt) => stmt
                .query_map(rusqlite::params![limit, offset], |row| {
                    Ok(QueryLogEntry {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        client_ip: row.get(2)?,
                        domain: row.get(3)?,
                        query_type: row.get(4)?,
                        action: row.get(5)?,
                        resolver: row.get(6)?,
                        latency_us: row.get(7)?,
                    })
                })
                .map(|rows| rows.filter_map(|r| r.ok()).collect())
                .unwrap_or_default(),
            Err(_) => vec![],
        }
    }

    /// Clear all query logs and pre-aggregated rollup tables.
    pub fn clear(pool: &DbPool) {
        let mut conn = match pool.get() {
            Ok(c) => c,
            Err(_) => return,
        };
        let deleted = match conn.transaction() {
            Ok(tx) => {
                let _ = tx.execute("DELETE FROM stats_hourly", []);
                let _ = tx.execute("DELETE FROM stats_clients_daily", []);
                let _ = tx.execute("DELETE FROM stats_blocked_domains_daily", []);
                let _ = tx.execute("DELETE FROM stats_resolvers_daily", []);
                let deleted = match tx.execute("DELETE FROM query_log", []) {
                    Ok(n) => n,
                    Err(e) => {
                        warn!("Failed to clear query log: {}", e);
                        0
                    }
                };
                let _ = tx.execute("DELETE FROM sqlite_sequence WHERE name='query_log'", []);
                let _ = tx.commit();
                deleted
            }
            Err(e) => {
                warn!("Failed to start transaction to clear query log: {}", e);
                0
            }
        };
        Self::compact_after_delete(&conn, deleted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_DB: AtomicU64 = AtomicU64::new(0);

    fn test_db_path() -> std::path::PathBuf {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_millis();
        let id = NEXT_DB.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("rustblocker-stats-test-{millis}-{id}.db"))
    }

    fn test_pool() -> DbPool {
        crate::db::create_pool(test_db_path()).expect("failed to create test database pool")
    }

    fn query_entry(domain: &str) -> QueryEntry {
        QueryEntry {
            client_ip: "127.0.0.1".parse().expect("valid test IP"),
            domain: domain.to_string(),
            query_type: RecordType::A,
            action: QueryAction::Blocked,
            resolver: None,
            latency_us: Some(10),
        }
    }

    #[tokio::test]
    async fn record_only_builds_live_events_when_subscribed() {
        let (log, writer) = QueryLog::new(test_pool(), Arc::new(AtomicU64::new(30)));

        assert_eq!(log.live_tx.receiver_count(), 0);
        log.record(query_entry("no-subscriber.example"));

        let mut rx = log.subscribe();
        assert_eq!(log.live_tx.receiver_count(), 1);
        log.record(query_entry("subscriber.example"));

        let live = rx.recv().await.expect("live query event");
        assert_eq!(live.domain, "subscriber.example");
        assert_eq!(live.action, "blocked");

        writer.abort();
    }

    #[test]
    fn stats_summary_counts_actions_in_one_pass() {
        let pool = test_pool();
        let conn = pool.get().expect("test db connection");
        let rows = [
            ("10.0.0.1", "blocked.example", "blocked", None, None),
            ("10.0.0.1", "blocked.example", "blocked", None, None),
            (
                "10.0.0.2",
                "forwarded.example",
                "forwarded",
                Some("1.1.1.1"),
                Some(20_u64),
            ),
            (
                "10.0.0.3",
                "forwarded.example",
                "forwarded",
                Some("1.1.1.1"),
                Some(40_u64),
            ),
            ("10.0.0.4", "rewritten.example", "rewritten", None, None),
        ];

        for (client_ip, domain, action, resolver, latency_us) in rows {
            conn.execute(
                "INSERT INTO query_log (timestamp, client_ip, domain, query_type, action, resolver, latency_us)
                 VALUES (datetime('now'), ?1, ?2, 'A', ?3, ?4, ?5)",
                rusqlite::params![client_ip, domain, action, resolver, latency_us],
            )
            .expect("insert query log row");
        }

        QueryLog::backfill_rollups_if_needed(&pool);
        let stats = QueryLog::get_stats(&pool, 10);

        assert_eq!(stats.total_queries, 5);
        assert_eq!(stats.blocked, 2);
        assert_eq!(stats.allowed, 0);
        assert_eq!(stats.rewritten, 1);
        assert_eq!(stats.forwarded, 2);
        assert_eq!(stats.top_blocked_domains[0].domain, "blocked.example");
        assert_eq!(stats.top_blocked_domains[0].count, 2);
        assert_eq!(stats.upstream_stats[0].resolver, "1.1.1.1");
        assert_eq!(stats.upstream_stats[0].avg_latency_us, 30);
    }

    #[test]
    fn query_trend_uses_bucket_counts_capped_by_retention() {
        let pool = test_pool();
        let conn = pool.get().expect("test db connection");
        for (timestamp, action) in [
            ("2023-12-30 23:59:59", "allowed"),
            ("2023-12-31 00:02:01", "blocked"),
            ("2024-01-01 00:01:58", "forwarded"),
        ] {
            conn.execute(
                "INSERT INTO query_log (timestamp, client_ip, domain, query_type, action)
                 VALUES (?1, '127.0.0.1', 'trend.example', 'A', ?2)",
                rusqlite::params![timestamp, action],
            )
            .expect("insert trend row");
        }

        QueryLog::rebuild_rollups(&pool);
        let trend = QueryLog::get_query_trend(&pool, 1_704_067_320, 30, 1);

        assert_eq!(trend.len(), 40);
        assert_eq!(
            trend.first().map(|point| point.timestamp),
            Some(1_703_983_080)
        );
        assert_eq!(trend.first().map(|point| point.blocked), Some(1));
        assert_eq!(
            trend.last().map(|point| point.timestamp),
            Some(1_704_067_320)
        );
        assert_eq!(trend.last().map(|point| point.forwarded), Some(1));
        assert_eq!(trend.iter().map(|point| point.total).sum::<u64>(), 2);

        let all_retained = QueryLog::get_query_trend(&pool, 1_704_067_320, 0, 0);
        assert_eq!(all_retained.iter().map(|point| point.total).sum::<u64>(), 3);

        QueryLog::clear(&pool);
        let cleared = QueryLog::get_query_trend(&pool, 1_704_067_320, 0, 0);
        assert!(cleared.iter().all(|point| point.total == 0));
    }

    #[test]
    fn pruning_query_log_compacts_wal() {
        let path = test_db_path();
        let pool = crate::db::create_pool(&path).expect("failed to create test database pool");
        let conn = pool.get().expect("test db connection");
        for i in 0..1_200 {
            conn.execute(
                "INSERT INTO query_log (timestamp, client_ip, domain, query_type, action) VALUES (datetime('now', '-2 days'), '127.0.0.1', ?1, 'A', 'blocked')",
                rusqlite::params![format!("old-{i}.example")],
            )
            .expect("insert old query log row");
        }
        drop(conn);

        QueryLog::flush_entries(&pool, vec![query_entry("fresh.example")], 1);

        let conn = pool.get().expect("test db connection after prune");
        let old_rows: u64 = conn
            .query_row(
                "SELECT COUNT(*) FROM query_log WHERE domain LIKE 'old-%'",
                [],
                |row| row.get(0),
            )
            .expect("count old rows");
        let fresh_rows: u64 = conn
            .query_row(
                "SELECT COUNT(*) FROM query_log WHERE domain = 'fresh.example'",
                [],
                |row| row.get(0),
            )
            .expect("count fresh rows");
        let wal_frames: u64 = conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| row.get(1))
            .expect("read WAL frame count");

        assert_eq!(old_rows, 0);
        assert_eq!(fresh_rows, 1);
        assert_eq!(wal_frames, 0, "prune should checkpoint and truncate WAL");

        drop(conn);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn query_log_keeps_only_timestamp_index_and_rollup_tables_exist() {
        let pool = test_pool();
        let conn = pool.get().expect("test db connection");
        let mut stmt = conn
            .prepare("PRAGMA index_list('query_log')")
            .expect("prepare index list");
        let indexes: HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("read index list")
            .filter_map(|row| row.ok())
            .collect();

        assert!(indexes.contains("idx_query_log_timestamp"));
        assert!(!indexes.contains("idx_query_log_domain"));
        assert!(!indexes.contains("idx_query_log_action_domain"));
        assert!(!indexes.contains("idx_query_log_resolver"));

        for table in [
            "stats_hourly",
            "stats_clients_daily",
            "stats_blocked_domains_daily",
            "stats_resolvers_daily",
        ] {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    rusqlite::params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(exists, 1, "missing rollup table {table}");
        }
    }

    #[test]
    fn flush_updates_rollups_incrementally() {
        let pool = test_pool();
        let entries = vec![
            QueryEntry {
                client_ip: "10.0.0.1".parse().unwrap(),
                domain: "ads.example".to_string(),
                query_type: RecordType::A,
                action: QueryAction::Blocked,
                resolver: None,
                latency_us: None,
            },
            QueryEntry {
                client_ip: "10.0.0.1".parse().unwrap(),
                domain: "ok.example".to_string(),
                query_type: RecordType::A,
                action: QueryAction::Forwarded,
                resolver: Some("1.1.1.1:53".to_string()),
                latency_us: Some(200),
            },
            QueryEntry {
                client_ip: "10.0.0.2".parse().unwrap(),
                domain: "ok2.example".to_string(),
                query_type: RecordType::AAAA,
                action: QueryAction::Forwarded,
                resolver: Some("1.1.1.1:53".to_string()),
                latency_us: Some(400),
            },
        ];
        QueryLog::flush_entries(&pool, entries, 30);

        let stats = QueryLog::get_stats(&pool, 10);
        assert_eq!(stats.total_queries, 3);
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.forwarded, 2);
        assert_eq!(stats.top_clients[0].ip, "10.0.0.1");
        assert_eq!(stats.top_clients[0].count, 2);
        assert_eq!(stats.top_blocked_domains[0].domain, "ads.example");
        assert_eq!(stats.upstream_stats[0].resolver, "1.1.1.1:53");
        assert_eq!(stats.upstream_stats[0].avg_latency_us, 300);
        assert_eq!(stats.upstream_stats[0].min_latency_us, 200);
        assert_eq!(stats.upstream_stats[0].max_latency_us, 400);
    }
}
