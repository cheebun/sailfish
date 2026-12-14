//! Cache commands, modelled on apt (SPEC L1–L6).
//!
//! ```text
//! sailfish cache remove <image> [--with-shared] [-y] [--dry-run]   like `apt remove`
//! sailfish cache clean [-y] [--dry-run]                              like `apt clean`
//! sailfish cache list                                                 what is cached, per image
//! sailfish cache stats                                                totals and hit ratio
//! ```
//!
//! Safe while the server runs: rows are deleted before files (E4), and a
//! client already streaming a file keeps its open descriptor.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::cache::Cache;
use crate::cache::db::{BlobRow, StatRow};
use crate::config::Config;
use crate::log::Logger;
use crate::metrics::Metrics;
use crate::reference::{ImageRef, parse_image_ref};
use crate::util::{format_size, now_ms};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheCommand {
    Remove {
        image: String,
        with_shared: bool,
        yes: bool,
        dry_run: bool,
    },
    Clean {
        yes: bool,
        dry_run: bool,
    },
    List,
    Stats,
}

/// Terminal I/O of a CLI command, replaceable in tests.
pub trait CliIo: Send {
    fn out(&mut self, line: &str);
    fn err(&mut self, line: &str);
    /// stdin is a terminal, so the user can be asked.
    fn interactive(&self) -> bool;
    fn ask(&mut self, question: &str) -> String;
}

fn short(d: &str) -> String {
    format!("{}…", &d[..d.len().min(19)])
}

fn total(rows: &[BlobRow]) -> u64 {
    rows.iter().map(|r| r.size.max(0) as u64).sum()
}

pub async fn open_for_cli(cfg: &Config, io: &mut dyn CliIo) -> Option<Arc<Cache>> {
    let Some(settings) = cfg.cache.clone() else {
        io.err("the cache is off (cache: false); nothing to do");
        return None;
    };
    let log = Arc::new(Logger::new(crate::log::Level::Warn));
    match Cache::open(settings, false, log, Arc::new(Metrics::default())).await {
        Ok(c) => Some(c),
        Err(e) => {
            io.err(&e);
            None
        }
    }
}

pub async fn run(cmd: &CacheCommand, cfg: &Config, io: &mut dyn CliIo) -> i32 {
    let image = match cmd {
        CacheCommand::Remove { image, .. } => match parse_image_ref(image) {
            Ok(r) => Some(r),
            Err(e) => {
                io.err(&e);
                return 1;
            }
        },
        _ => None,
    };
    let Some(cache) = open_for_cli(cfg, io).await else {
        return 1;
    };
    let code = run_open(cmd, image, cfg, &cache, io).await;
    cache.close().await;
    code
}

async fn run_open(
    cmd: &CacheCommand,
    image: Option<ImageRef>,
    cfg: &Config,
    cache: &Cache,
    io: &mut dyn CliIo,
) -> i32 {
    let r = match cmd {
        CacheCommand::List => return list(cache, io).await,
        CacheCommand::Stats => return stats(cfg, cache, io).await,
        CacheCommand::Remove { with_shared, .. } => {
            plan_remove(cache, image.as_ref().unwrap(), *with_shared, io).await
        }
        CacheCommand::Clean { .. } => plan_clean(cache, io).await,
    };
    let doomed = match r {
        Ok(d) => d,
        Err(e) => {
            io.err(&format!("cache database: {e}"));
            return 1;
        }
    };
    if doomed.is_empty() {
        io.out("Nothing to remove.");
        return 0;
    }
    let (yes, dry_run) = match cmd {
        CacheCommand::Remove { yes, dry_run, .. } | CacheCommand::Clean { yes, dry_run } => {
            (*yes, *dry_run)
        }
        _ => unreachable!(),
    };
    if dry_run {
        return 0;
    }
    if let Some(code) = confirm(yes, io) {
        return code;
    }
    for row in &doomed {
        if let Err(e) = cache.remove_blob(&row.digest).await {
            io.err(&format!("could not remove {}: {e}", row.digest));
            return 1;
        }
    }
    io.out(&format!(
        "Removed {} objects ({}).",
        doomed.len(),
        format_size(total(&doomed))
    ));
    0
}

async fn plan_clean(cache: &Cache, io: &mut dyn CliIo) -> Result<Vec<BlobRow>, sqlx::Error> {
    let rows = cache.db.all().await?;
    if !rows.is_empty() {
        io.out(&format!(
            "The following {} objects will be removed ({}):",
            rows.len(),
            format_size(total(&rows))
        ));
        for r in &rows {
            io.out(&format!(
                "  {}  {}",
                short(&r.digest),
                format_size(r.size.max(0) as u64)
            ));
        }
    }
    Ok(rows)
}

async fn plan_remove(
    cache: &Cache,
    image: &ImageRef,
    with_shared: bool,
    io: &mut dyn CliIo,
) -> Result<Vec<BlobRow>, sqlx::Error> {
    let name = format!("{}/{}", image.registry, image.repository);
    let mut exclusive = Vec::new();
    let mut shared: Vec<(BlobRow, Vec<String>)> = Vec::new();
    for row in cache.db.by_repo(&image.registry, &image.repository).await? {
        let others: Vec<String> = cache
            .db
            .users(&row.digest)
            .await?
            .into_iter()
            .filter(|(r, p)| !(r == &image.registry && p == &image.repository))
            .map(|(r, p)| format!("{r}/{p}"))
            .collect();
        if others.is_empty() {
            exclusive.push(row);
        } else {
            shared.push((row, others));
        }
    }
    if !exclusive.is_empty() {
        io.out(&format!(
            "The following {} objects are used only by {name} and will be removed ({}):",
            exclusive.len(),
            format_size(total(&exclusive))
        ));
        for r in &exclusive {
            io.out(&format!(
                "  {}  {}",
                short(&r.digest),
                format_size(r.size.max(0) as u64)
            ));
        }
    }
    if !shared.is_empty() {
        let rows: Vec<BlobRow> = shared.iter().map(|(r, _)| r.clone()).collect();
        let verb = if with_shared {
            "will be removed too"
        } else {
            "will be kept"
        };
        io.out(&format!(
            "The following {} objects are also used by other images and {verb} ({}):",
            shared.len(),
            format_size(total(&rows))
        ));
        for (r, others) in &shared {
            io.out(&format!(
                "  {}  {}  {}",
                short(&r.digest),
                format_size(r.size.max(0) as u64),
                others.join(", ")
            ));
        }
        if !with_shared {
            io.out(
                "  (use --with-shared to remove them too; those images will download them again)",
            );
        }
    }
    let mut doomed = exclusive;
    if with_shared {
        doomed.extend(shared.into_iter().map(|(r, _)| r));
    }
    Ok(doomed)
}

/// None = go ahead; otherwise the exit code. Only y/yes confirms (L4).
fn confirm(yes: bool, io: &mut dyn CliIo) -> Option<i32> {
    if yes {
        return None;
    }
    if !io.interactive() {
        io.err("refusing to delete without a terminal to ask on; pass -y to confirm");
        return Some(1);
    }
    let answer = io.ask("Continue? [y/N] ").trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        return None;
    }
    io.out("Aborted.");
    Some(1)
}

pub fn ago(ts: Option<i64>, now: i64) -> String {
    let Some(ts) = ts else { return "-".into() };
    let s = ((now - ts).max(0) as f64 / 1000.0).round() as i64;
    match s {
        0..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", (s as f64 / 60.0).round()),
        3600..86_400 => format!("{}h ago", (s as f64 / 3600.0).round()),
        _ => format!("{}d ago", (s as f64 / 86_400.0).round()),
    }
}

fn table(rows: &[Vec<String>]) -> Vec<String> {
    let cols = rows[0].len();
    let widths: Vec<usize> = (0..cols)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    rows.iter()
        .map(|r| {
            let cells: Vec<String> = r
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if i + 1 == cols {
                        c.clone()
                    } else {
                        format!("{c:<w$}", w = widths[i])
                    }
                })
                .collect();
            cells.join("  ").trim_end().to_string()
        })
        .collect()
}

/// `cache list`: one line per repository, largest first (L6).
async fn list(cache: &Cache, io: &mut dyn CliIo) -> i32 {
    let repos = match cache.db.repositories().await {
        Ok(r) => r,
        Err(e) => {
            io.err(&format!("cache database: {e}"));
            return 1;
        }
    };
    if repos.is_empty() {
        io.out("The cache is empty.");
        return 0;
    }
    let now = now_ms();
    let mut rows = vec![
        ["IMAGE", "OBJECTS", "MANIFESTS", "SIZE", "LAST USED"]
            .map(String::from)
            .to_vec(),
    ];
    for r in repos {
        rows.push(vec![
            format!("{}/{}", r.registry, r.repository),
            r.objects.to_string(),
            r.manifests.to_string(),
            format_size(r.bytes.max(0) as u64),
            ago(Some(r.last_used_at), now),
        ]);
    }
    for l in table(&rows) {
        io.out(&l);
    }
    io.out("(objects shared by several images count for each of them)");
    0
}

/// `cache stats`: totals, fill level, hit ratio (L6).
async fn stats(cfg: &Config, cache: &Cache, io: &mut dyn CliIo) -> i32 {
    let c = cfg.cache.as_ref().expect("cache on");
    let (s, stat_rows) = match (cache.db.summary().await, cache.db.stats().await) {
        (Ok(s), Ok(r)) => (s, r),
        (Err(e), _) | (_, Err(e)) => {
            io.err(&format!("cache database: {e}"));
            return 1;
        }
    };
    if s.objects == 0 && stat_rows.is_empty() {
        io.out("The cache is empty.");
        return 0;
    }
    let now = now_ms();
    let pct = if c.max_size > 0 {
        (s.bytes as f64 / c.max_size as f64 * 100.0).round() as i64
    } else {
        0
    };
    io.out(&format!(
        "Cache:      {} (db {})",
        c.dir.display(),
        c.sqlite_path.display()
    ));
    io.out(&format!(
        "Objects:    {} ({} blobs, {} manifests)",
        s.objects,
        s.objects - s.manifests,
        s.manifests
    ));
    io.out(&format!(
        "Size:       {} of {} ({pct}%)",
        format_size(s.bytes.max(0) as u64),
        c.max_size_text
    ));
    io.out(&format!("Max age:    {}", c.max_age_text));
    io.out(&format!(
        "Last used:  oldest {}, newest {}",
        ago(s.oldest, now),
        ago(s.newest, now)
    ));
    io.out("");
    if stat_rows.is_empty() {
        io.out("No requests recorded yet (the server saves its counters every minute).");
        return 0;
    }
    let mut by_kind: BTreeMap<String, BTreeMap<String, StatRow>> = BTreeMap::new();
    for r in stat_rows {
        by_kind
            .entry(r.kind.clone())
            .or_default()
            .insert(r.outcome.clone(), r);
    }
    io.out("Requests (the server saves its counters every minute):");
    let mut rows = vec![
        [
            "KIND",
            "HIT",
            "MISS",
            "BYPASS",
            "HIT RATIO",
            "SERVED FROM CACHE",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let mut saved = 0i64;
    for (kind, o) in &by_kind {
        let n = |k: &str| o.get(k).map_or(0, |r| r.requests);
        let hit_bytes = o.get("hit").map_or(0, |r| r.bytes);
        let (hit, miss) = (n("hit"), n("miss"));
        let ratio = if hit + miss > 0 {
            format!(
                "{}%",
                (hit as f64 / (hit + miss) as f64 * 100.0).round() as i64
            )
        } else {
            "-".into()
        };
        saved += hit_bytes;
        rows.push(vec![
            kind.clone(),
            hit.to_string(),
            miss.to_string(),
            n("bypass").to_string(),
            ratio,
            format_size(hit_bytes.max(0) as u64),
        ]);
    }
    for l in table(&rows) {
        io.out(&format!("  {l}"));
    }
    io.out(&format!(
        "Upstream traffic saved: {}",
        format_size(saved.max(0) as u64)
    ));
    0
}
