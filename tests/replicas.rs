//! Two replicas sharing `token_secret`, S3 and PostgreSQL (SPEC A7, C6, E3).
//! Runs only when SAILFISH_TEST_S3 and SAILFISH_TEST_POSTGRES_URL are set.

mod support;

use std::time::Duration;

use sailfish::config::{Config, StorageSettings};
use support::*;

const SECRET: &str = "replica-shared-secret-0123456789abcdef";

/// Two instances on the same bucket prefix and database schema; each has its
/// own staging directory, as each pod has its own emptyDir.
async fn pair(fake: &Fake, extra: &str) -> Option<(Sf, Sf)> {
    if !backends().starts_with("s3+postgres") {
        eprintln!(
            "skipped: needs SAILFISH_TEST_S3 and SAILFISH_TEST_POSTGRES_URL ({})",
            backends()
        );
        return None;
    }
    let yaml = format!(
        "{USERS}token_secret: \"{SECRET}\"\n{}{extra}",
        regs(fake, &["docker.io"])
    );
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a_cfg = config_in(&yaml, da.path());
    let mut b_cfg: Config = a_cfg.clone();
    if let Some(c) = b_cfg.cache.as_mut()
        && let StorageSettings::S3(s3) = &mut c.storage
    {
        s3.staging_dir = db.path().join("staging");
    }
    let t = sailfish::server::HEADER_READ_TIMEOUT;
    let a = start_cfg(a_cfg, da, false, t).await;
    let b = start_cfg(b_cfg, db, false, t).await;
    Some((a, b))
}

#[tokio::test]
async fn a7_a_token_from_one_replica_works_on_the_other() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let Some((a, b)) = pair(&fake, "").await else {
        return;
    };
    let t = token(&a, "node", "node-password").await;
    assert_eq!(get(&b.u("/v2/"), Some(&t)).await.0, 200);
}

#[tokio::test]
async fn c6_objects_cached_by_one_replica_are_hits_on_the_other() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let Some((a, b)) = pair(&fake, "").await else {
        return;
    };
    let t = token(&a, "node", "node-password").await;
    let data = bytes(200_000, 7);
    let d = fake.add_blob(&data, Mode::Plain);
    let (s, _, body) = get(&blob_url(&a, "library/x", &d, "docker.io"), Some(&t)).await;
    assert_eq!((s, &body[..]), (200, &data[..]));
    drain(&a).await;
    fake.clear();
    let (s, _, body) = get(&blob_url(&b, "library/x", &d, "docker.io"), Some(&t)).await;
    assert_eq!((s, &body[..]), (200, &data[..]));
    assert!(b.access_for(&d).contains("cache=hit send=copy"));
    assert!(
        fake.requests().is_empty(),
        "served from S3, not the upstream"
    );

    // Concurrent misses on both replicas: no locking across replicas, but
    // one object and one row in the end, both identical.
    fake.set_slow_ms(50);
    let data2 = bytes(100_000, 11);
    let d2 = fake.add_blob(&data2, Mode::Slow);
    let (ua, ub) = (
        blob_url(&a, "library/y", &d2, "docker.io"),
        blob_url(&b, "library/y", &d2, "docker.io"),
    );
    let (ta, tb) = (t.clone(), t.clone());
    let (ra, rb) = tokio::join!(
        tokio::spawn(async move { get(&ua, Some(&ta)).await }),
        tokio::spawn(async move { get(&ub, Some(&tb)).await })
    );
    assert_eq!(&ra.unwrap().2[..], &data2[..]);
    assert_eq!(&rb.unwrap().2[..], &data2[..]);
    drain(&a).await;
    drain(&b).await;
    assert_eq!(obj_bytes(&a, &d2).await, data2);
    let rows = cache(&a)
        .db
        .all()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.digest == d2)
        .count();
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn e3_only_one_replica_sweeps_at_a_time() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let Some((a, b)) = pair(&fake, "cache: {max_age: 1m}\n").await else {
        return;
    };
    let t = token(&a, "node", "node-password").await;
    let d = fake.add_blob(&bytes(3000, 3), Mode::Plain);
    get(&blob_url(&a, "library/z", &d, "docker.io"), Some(&t)).await;
    drain(&a).await;
    cache(&a).db.set_last_used(&d, 1).await.unwrap();
    cache(&b).set_serve_grace(Duration::ZERO);

    // Replica A is sweeping: B skips its round.
    let lock = cache(&a)
        .db
        .try_sweep_lock()
        .await
        .unwrap()
        .expect("A gets the lock");
    assert!(
        cache(&b).db.try_sweep_lock().await.unwrap().is_none(),
        "the lock is exclusive"
    );
    cache(&b).sweep().await;
    assert!(
        cache(&b).db.get(&d).await.unwrap().is_some(),
        "B did not evict while A held the lock"
    );

    lock.release().await;
    cache(&b).sweep().await;
    assert!(cache(&b).db.get(&d).await.unwrap().is_none());
    assert!(!obj_exists(&b, &d).await);
}
