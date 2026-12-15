//! Cache metadata (SPEC C8): SQLite or PostgreSQL, one logical schema.
//!
//! Every query is written once, with `$N` placeholders (both engines accept
//! them), and runs on whichever pool is configured (`on_pool!`). Aggregates
//! are cast to BIGINT so both engines return the same Rust type (PostgreSQL's
//! `SUM(bigint)` is `numeric`). Existing databases are upgraded in place,
//! never recreated (C8): the production cache predates sailfish.

use std::path::Path;
use std::time::Duration;

use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use sqlx::{ConnectOptions, Postgres};

use crate::config::DatabaseSettings;

pub type DbResult<T> = Result<T, sqlx::Error>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobRow {
    pub digest: String,
    pub size: i64,
    pub last_used_at: i64,
    /// Set for manifests (C10); None for layers and configs.
    pub media_type: Option<String>,
}

type RowT = (String, i64, i64, Option<String>);
type RepoRow = (String, String, i64, Option<i64>, Option<i64>, Option<i64>);
type SummaryRow = (i64, Option<i64>, Option<i64>, Option<i64>, Option<i64>);

fn row(t: RowT) -> BlobRow {
    BlobRow {
        digest: t.0,
        size: t.1,
        last_used_at: t.2,
        media_type: t.3,
    }
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub objects: i64,
    pub manifests: i64,
    pub bytes: i64,
    pub oldest: Option<i64>,
    pub newest: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct RepoSummary {
    pub registry: String,
    pub repository: String,
    pub objects: i64,
    pub manifests: i64,
    pub bytes: i64,
    pub last_used_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatRow {
    pub kind: String,
    pub outcome: String,
    pub requests: i64,
    pub bytes: i64,
}

const SQLITE_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS blobs (
       digest       TEXT PRIMARY KEY,
       size         INTEGER NOT NULL,
       created_at   INTEGER NOT NULL,
       last_used_at INTEGER NOT NULL,
       media_type   TEXT
     )",
    "CREATE INDEX IF NOT EXISTS blobs_last_used ON blobs (last_used_at)",
    "CREATE TABLE IF NOT EXISTS blob_refs (
       digest       TEXT NOT NULL REFERENCES blobs (digest) ON DELETE CASCADE,
       registry     TEXT NOT NULL,
       repository   TEXT NOT NULL,
       last_used_at INTEGER NOT NULL,
       PRIMARY KEY (digest, registry, repository)
     )",
    "CREATE TABLE IF NOT EXISTS stats (
       kind     TEXT NOT NULL,
       outcome  TEXT NOT NULL,
       requests INTEGER NOT NULL,
       bytes    INTEGER NOT NULL,
       PRIMARY KEY (kind, outcome)
     )",
];

const PG_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS blobs (
       digest       TEXT PRIMARY KEY,
       size         BIGINT NOT NULL,
       created_at   BIGINT NOT NULL,
       last_used_at BIGINT NOT NULL,
       media_type   TEXT
     )",
    "ALTER TABLE blobs ADD COLUMN IF NOT EXISTS media_type TEXT",
    "CREATE INDEX IF NOT EXISTS blobs_last_used ON blobs (last_used_at)",
    "CREATE TABLE IF NOT EXISTS blob_refs (
       digest       TEXT NOT NULL REFERENCES blobs (digest) ON DELETE CASCADE,
       registry     TEXT NOT NULL,
       repository   TEXT NOT NULL,
       last_used_at BIGINT NOT NULL,
       PRIMARY KEY (digest, registry, repository)
     )",
    "CREATE INDEX IF NOT EXISTS blob_refs_repo ON blob_refs (registry, repository)",
    "CREATE TABLE IF NOT EXISTS stats (
       kind     TEXT NOT NULL,
       outcome  TEXT NOT NULL,
       requests BIGINT NOT NULL,
       bytes    BIGINT NOT NULL,
       PRIMARY KEY (kind, outcome)
     )",
];

/// Advisory locks are keyed by (hash of the current schema, purpose), so
/// deployments sharing a database in different schemas do not block each
/// other. Purposes: schema setup, eviction sweeps (E3).
const SCHEMA_LOCK: i32 = 0;
const SWEEP_LOCK: i32 = 1;

enum Pool {
    Sqlite(SqlitePool),
    Pg(PgPool),
}

/// Run the same query code on whichever pool is configured; `$p` is the pool.
macro_rules! on_pool {
    ($self:expr, |$p:ident| $body:expr) => {
        match &$self.pool {
            Pool::Sqlite($p) => $body,
            Pool::Pg($p) => $body,
        }
    };
}

pub struct Db {
    pool: Pool,
}

/// Held while this replica sweeps (E3). Release it explicitly.
pub struct SweepLock(Option<PoolConnection<Postgres>>);

impl SweepLock {
    pub async fn release(self) {
        if let Some(mut conn) = self.0 {
            let r = sqlx::query("SELECT pg_advisory_unlock(hashtext(current_schema()), $1)")
                .bind(SWEEP_LOCK)
                .execute(&mut *conn)
                .await;
            if r.is_err() {
                // A session that may still hold the lock must not go back to the pool.
                let _ = conn.close().await;
            }
        }
    }
}

impl Db {
    pub async fn open(settings: &DatabaseSettings) -> DbResult<Db> {
        match settings {
            DatabaseSettings::Sqlite { path } => Self::open_sqlite(path).await,
            DatabaseSettings::Postgres { url } => Self::open_pg(url).await,
        }
    }

    async fn open_sqlite(path: &Path) -> DbResult<Db> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        for stmt in SQLITE_SCHEMA {
            sqlx::query(*stmt).execute(&pool).await?;
        }
        // Databases created before manifests were cached lack the column.
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM pragma_table_info('blobs') WHERE name = 'media_type'",
        )
        .fetch_one(&pool)
        .await?;
        if n == 0 {
            sqlx::query("ALTER TABLE blobs ADD COLUMN media_type TEXT")
                .execute(&pool)
                .await?;
        }
        Ok(Db {
            pool: Pool::Sqlite(pool),
        })
    }

    async fn open_pg(url: &str) -> DbResult<Db> {
        crate::init_crypto();
        // Statement logging would print every query at info level.
        let opts: PgConnectOptions = url.parse::<PgConnectOptions>()?.disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(opts)
            .await?;
        // Replicas starting together must not race on CREATE TABLE.
        let mut conn = pool.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock(hashtext(current_schema()), $1)")
            .bind(SCHEMA_LOCK)
            .execute(&mut *conn)
            .await?;
        let mut result = Ok(());
        for stmt in PG_SCHEMA {
            if let Err(e) = sqlx::query(*stmt).execute(&mut *conn).await {
                result = Err(e);
                break;
            }
        }
        let _ = sqlx::query("SELECT pg_advisory_unlock(hashtext(current_schema()), $1)")
            .bind(SCHEMA_LOCK)
            .execute(&mut *conn)
            .await;
        drop(conn);
        result?;
        Ok(Db {
            pool: Pool::Pg(pool),
        })
    }

    pub async fn close(&self) {
        on_pool!(self, |p| p.close().await)
    }

    /// Trivial query for /readyz (R2).
    pub async fn ping(&self) -> DbResult<()> {
        on_pool!(self, |p| sqlx::query("SELECT 1")
            .execute(p)
            .await
            .map(|_| ()))
    }

    /// Only one replica sweeps at a time (E3). None = another one is sweeping.
    /// SQLite has a single writer process, so it always gets the lock.
    pub async fn try_sweep_lock(&self) -> DbResult<Option<SweepLock>> {
        let Pool::Pg(p) = &self.pool else {
            return Ok(Some(SweepLock(None)));
        };
        let mut conn = p.acquire().await?;
        let (got,): (bool,) =
            sqlx::query_as("SELECT pg_try_advisory_lock(hashtext(current_schema()), $1)")
                .bind(SWEEP_LOCK)
                .fetch_one(&mut *conn)
                .await?;
        Ok(got.then_some(SweepLock(Some(conn))))
    }

    pub async fn get(&self, digest: &str) -> DbResult<Option<BlobRow>> {
        let q = "SELECT digest, size, last_used_at, media_type FROM blobs WHERE digest = $1";
        let r = on_pool!(self, |p| sqlx::query_as::<_, RowT>(q)
            .bind(digest)
            .fetch_optional(p)
            .await)?;
        Ok(r.map(row))
    }

    /// Record a committed object and the repository that asked for it. A
    /// manifest passes its media type; a later insert of the same bytes as a
    /// blob keeps it. Idempotent, so replicas may insert the same object (C6).
    pub async fn insert(
        &self,
        digest: &str,
        size: i64,
        now: i64,
        reference: (&str, &str),
        media_type: Option<&str>,
    ) -> DbResult<()> {
        let blob = "INSERT INTO blobs (digest, size, created_at, last_used_at, media_type) VALUES ($1, $2, $3, $3, $4)
             ON CONFLICT (digest) DO UPDATE SET size = excluded.size, last_used_at = excluded.last_used_at,
               media_type = COALESCE(excluded.media_type, blobs.media_type)";
        let r = "INSERT INTO blob_refs (digest, registry, repository, last_used_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (digest, registry, repository) DO UPDATE SET last_used_at = excluded.last_used_at";
        on_pool!(self, |p| {
            let mut tx = p.begin().await?;
            sqlx::query(blob)
                .bind(digest)
                .bind(size)
                .bind(now)
                .bind(media_type)
                .execute(&mut *tx)
                .await?;
            sqlx::query(r)
                .bind(digest)
                .bind(reference.0)
                .bind(reference.1)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        })
    }

    /// Mark an object as used by a repository at `now` (no-op if it is gone).
    pub async fn touch(
        &self,
        digest: &str,
        registry: &str,
        repository: &str,
        now: i64,
    ) -> DbResult<()> {
        let upd = "UPDATE blobs SET last_used_at = $2 WHERE digest = $1";
        let r = "INSERT INTO blob_refs (digest, registry, repository, last_used_at)
             SELECT $1, $2, $3, $4 WHERE EXISTS (SELECT 1 FROM blobs WHERE digest = $1)
             ON CONFLICT (digest, registry, repository) DO UPDATE SET last_used_at = excluded.last_used_at";
        on_pool!(self, |p| {
            let mut tx = p.begin().await?;
            sqlx::query(upd)
                .bind(digest)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            sqlx::query(r)
                .bind(digest)
                .bind(registry)
                .bind(repository)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        })
    }

    pub async fn delete(&self, digest: &str) -> DbResult<()> {
        let q = "DELETE FROM blobs WHERE digest = $1";
        on_pool!(self, |p| sqlx::query(q)
            .bind(digest)
            .execute(p)
            .await
            .map(|_| ()))
    }

    pub async fn total_size(&self) -> DbResult<i64> {
        let q = "SELECT CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM blobs";
        let (n,): (i64,) = on_pool!(self, |p| sqlx::query_as(q).fetch_one(p).await)?;
        Ok(n)
    }

    async fn rows(&self, q: &'static str) -> DbResult<Vec<BlobRow>> {
        let r = on_pool!(self, |p| sqlx::query_as::<_, RowT>(q).fetch_all(p).await)?;
        Ok(r.into_iter().map(row).collect())
    }

    /// Least recently used first (eviction order, E1).
    pub async fn all_by_lru(&self) -> DbResult<Vec<BlobRow>> {
        self.rows("SELECT digest, size, last_used_at, media_type FROM blobs ORDER BY last_used_at ASC, digest ASC")
            .await
    }

    pub async fn all(&self) -> DbResult<Vec<BlobRow>> {
        self.rows("SELECT digest, size, last_used_at, media_type FROM blobs ORDER BY digest")
            .await
    }

    /// Objects referenced by one repository (L2).
    pub async fn by_repo(&self, registry: &str, repository: &str) -> DbResult<Vec<BlobRow>> {
        let q = "SELECT b.digest, b.size, b.last_used_at, b.media_type FROM blobs b
                 JOIN blob_refs r ON r.digest = b.digest
                 WHERE r.registry = $1 AND r.repository = $2 ORDER BY b.digest";
        let r = on_pool!(self, |p| sqlx::query_as::<_, RowT>(q)
            .bind(registry)
            .bind(repository)
            .fetch_all(p)
            .await)?;
        Ok(r.into_iter().map(row).collect())
    }

    /// Repositories that have used an object.
    pub async fn users(&self, digest: &str) -> DbResult<Vec<(String, String)>> {
        let q = "SELECT registry, repository FROM blob_refs WHERE digest = $1 ORDER BY registry, repository";
        on_pool!(self, |p| sqlx::query_as(q).bind(digest).fetch_all(p).await)
    }

    pub async fn summary(&self) -> DbResult<Summary> {
        let q = "SELECT COUNT(*),
                        CAST(SUM(CASE WHEN media_type IS NOT NULL THEN 1 ELSE 0 END) AS BIGINT),
                        CAST(SUM(size) AS BIGINT), MIN(last_used_at), MAX(last_used_at)
                 FROM blobs";
        let r: SummaryRow = on_pool!(self, |p| sqlx::query_as(q).fetch_one(p).await)?;
        Ok(Summary {
            objects: r.0,
            manifests: r.1.unwrap_or(0),
            bytes: r.2.unwrap_or(0),
            oldest: r.3,
            newest: r.4,
        })
    }

    /// Per repository: objects it uses and their size (shared objects count for each).
    pub async fn repositories(&self) -> DbResult<Vec<RepoSummary>> {
        let q = "SELECT r.registry, r.repository, COUNT(*),
                        CAST(SUM(CASE WHEN b.media_type IS NOT NULL THEN 1 ELSE 0 END) AS BIGINT),
                        CAST(SUM(b.size) AS BIGINT), MAX(r.last_used_at)
                 FROM blob_refs r JOIN blobs b ON b.digest = r.digest
                 GROUP BY r.registry, r.repository ORDER BY SUM(b.size) DESC, r.registry, r.repository";
        let rows: Vec<RepoRow> = on_pool!(self, |p| sqlx::query_as(q).fetch_all(p).await)?;
        Ok(rows
            .into_iter()
            .map(|r| RepoSummary {
                registry: r.0,
                repository: r.1,
                objects: r.2,
                manifests: r.3.unwrap_or(0),
                bytes: r.4.unwrap_or(0),
                last_used_at: r.5.unwrap_or(0),
            })
            .collect())
    }

    pub async fn add_stats(&self, rows: &[StatRow]) -> DbResult<()> {
        let q = "INSERT INTO stats (kind, outcome, requests, bytes) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (kind, outcome) DO UPDATE SET requests = stats.requests + excluded.requests,
                   bytes = stats.bytes + excluded.bytes";
        on_pool!(self, |p| {
            let mut tx = p.begin().await?;
            for r in rows {
                sqlx::query(q)
                    .bind(&r.kind)
                    .bind(&r.outcome)
                    .bind(r.requests)
                    .bind(r.bytes)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await
        })
    }

    pub async fn stats(&self) -> DbResult<Vec<StatRow>> {
        let q = "SELECT kind, outcome, requests, bytes FROM stats ORDER BY kind, outcome";
        let rows: Vec<(String, String, i64, i64)> =
            on_pool!(self, |p| sqlx::query_as(q).fetch_all(p).await)?;
        Ok(rows
            .into_iter()
            .map(|r| StatRow {
                kind: r.0,
                outcome: r.1,
                requests: r.2,
                bytes: r.3,
            })
            .collect())
    }

    pub async fn unused_since(&self, cutoff: i64) -> DbResult<Vec<String>> {
        let q = "SELECT digest FROM blobs WHERE last_used_at < $1";
        let rows: Vec<(String,)> =
            on_pool!(self, |p| sqlx::query_as(q).bind(cutoff).fetch_all(p).await)?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Set `last_used_at` directly (tests: an injected clock for E1/E2).
    pub async fn set_last_used(&self, digest: &str, at: i64) -> DbResult<()> {
        let q = "UPDATE blobs SET last_used_at = $2 WHERE digest = $1";
        on_pool!(self, |p| sqlx::query(q)
            .bind(digest)
            .bind(at)
            .execute(p)
            .await
            .map(|_| ()))
    }
}
