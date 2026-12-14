//! Cache metadata in SQLite (SPEC C8). Same logical schema as mako, so a
//! mako cache directory can be taken over as is.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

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

const SCHEMA: &[&str] = &[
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

pub struct Db {
    pool: SqlitePool,
}

impl Db {
    pub async fn open(path: &Path) -> DbResult<Db> {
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
        for stmt in SCHEMA {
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
        Ok(Db { pool })
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Trivial query for /readyz (R2).
    pub async fn ping(&self) -> DbResult<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
    }

    pub async fn get(&self, digest: &str) -> DbResult<Option<BlobRow>> {
        let q = "SELECT digest, size, last_used_at, media_type FROM blobs WHERE digest = ?1";
        Ok(sqlx::query_as::<_, RowT>(q)
            .bind(digest)
            .fetch_optional(&self.pool)
            .await?
            .map(row))
    }

    /// Record a committed object and the repository that asked for it. A
    /// manifest passes its media type; a later insert of the same bytes as a
    /// blob keeps it.
    pub async fn insert(
        &self,
        digest: &str,
        size: i64,
        now: i64,
        reference: (&str, &str),
        media_type: Option<&str>,
    ) -> DbResult<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO blobs (digest, size, created_at, last_used_at, media_type) VALUES (?1, ?2, ?3, ?3, ?4)
             ON CONFLICT (digest) DO UPDATE SET size = excluded.size, last_used_at = excluded.last_used_at,
               media_type = COALESCE(excluded.media_type, blobs.media_type)",
        )
        .bind(digest)
        .bind(size)
        .bind(now)
        .bind(media_type)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO blob_refs (digest, registry, repository, last_used_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (digest, registry, repository) DO UPDATE SET last_used_at = excluded.last_used_at",
        )
        .bind(digest)
        .bind(reference.0)
        .bind(reference.1)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    /// Mark an object as used by a repository at `now` (no-op if it is gone).
    pub async fn touch(
        &self,
        digest: &str,
        registry: &str,
        repository: &str,
        now: i64,
    ) -> DbResult<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE blobs SET last_used_at = ?2 WHERE digest = ?1")
            .bind(digest)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO blob_refs (digest, registry, repository, last_used_at)
             SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM blobs WHERE digest = ?1)
             ON CONFLICT (digest, registry, repository) DO UPDATE SET last_used_at = excluded.last_used_at",
        )
        .bind(digest)
        .bind(registry)
        .bind(repository)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    pub async fn delete(&self, digest: &str) -> DbResult<()> {
        sqlx::query("DELETE FROM blobs WHERE digest = ?1")
            .bind(digest)
            .execute(&self.pool)
            .await
            .map(|_| ())
    }

    pub async fn total_size(&self) -> DbResult<i64> {
        let (n,): (i64,) = sqlx::query_as("SELECT COALESCE(SUM(size), 0) FROM blobs")
            .fetch_one(&self.pool)
            .await?;
        Ok(n)
    }

    /// Least recently used first (eviction order, E1).
    pub async fn all_by_lru(&self) -> DbResult<Vec<BlobRow>> {
        let q = "SELECT digest, size, last_used_at, media_type FROM blobs ORDER BY last_used_at ASC, digest ASC";
        Ok(sqlx::query_as::<_, RowT>(q)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(row)
            .collect())
    }

    pub async fn all(&self) -> DbResult<Vec<BlobRow>> {
        let q = "SELECT digest, size, last_used_at, media_type FROM blobs ORDER BY digest";
        Ok(sqlx::query_as::<_, RowT>(q)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(row)
            .collect())
    }

    /// Objects referenced by one repository (L2).
    pub async fn by_repo(&self, registry: &str, repository: &str) -> DbResult<Vec<BlobRow>> {
        let q = "SELECT b.digest, b.size, b.last_used_at, b.media_type FROM blobs b
                 JOIN blob_refs r ON r.digest = b.digest
                 WHERE r.registry = ?1 AND r.repository = ?2 ORDER BY b.digest";
        Ok(sqlx::query_as::<_, RowT>(q)
            .bind(registry)
            .bind(repository)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(row)
            .collect())
    }

    /// Repositories that have used an object.
    pub async fn users(&self, digest: &str) -> DbResult<Vec<(String, String)>> {
        sqlx::query_as("SELECT registry, repository FROM blob_refs WHERE digest = ?1 ORDER BY registry, repository")
            .bind(digest)
            .fetch_all(&self.pool)
            .await
    }

    pub async fn summary(&self) -> DbResult<Summary> {
        let r: (i64, Option<i64>, Option<i64>, Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT COUNT(*), SUM(media_type IS NOT NULL), SUM(size), MIN(last_used_at), MAX(last_used_at) FROM blobs",
        )
        .fetch_one(&self.pool)
        .await?;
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
        let rows: Vec<RepoRow> = sqlx::query_as(
            "SELECT r.registry, r.repository, COUNT(*), SUM(b.media_type IS NOT NULL), SUM(b.size), MAX(r.last_used_at)
             FROM blob_refs r JOIN blobs b ON b.digest = r.digest
             GROUP BY r.registry, r.repository ORDER BY SUM(b.size) DESC, r.registry, r.repository",
        )
        .fetch_all(&self.pool)
        .await?;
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
        let mut tx = self.pool.begin().await?;
        for r in rows {
            sqlx::query(
                "INSERT INTO stats (kind, outcome, requests, bytes) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (kind, outcome) DO UPDATE SET requests = requests + excluded.requests,
                   bytes = bytes + excluded.bytes",
            )
            .bind(&r.kind)
            .bind(&r.outcome)
            .bind(r.requests)
            .bind(r.bytes)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await
    }

    pub async fn stats(&self) -> DbResult<Vec<StatRow>> {
        let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
            "SELECT kind, outcome, requests, bytes FROM stats ORDER BY kind, outcome",
        )
        .fetch_all(&self.pool)
        .await?;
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
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT digest FROM blobs WHERE last_used_at < ?1")
                .bind(cutoff)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Set `last_used_at` directly (tests: an injected clock for E1/E2).
    pub async fn set_last_used(&self, digest: &str, at: i64) -> DbResult<()> {
        sqlx::query("UPDATE blobs SET last_used_at = ?2 WHERE digest = ?1")
            .bind(digest)
            .bind(at)
            .execute(&self.pool)
            .await
            .map(|_| ())
    }
}
