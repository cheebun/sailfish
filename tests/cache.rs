//! Blob cache (C1–C10), automatic cleanup (E1–E6) and zero-copy hits (Z1–Z5).

mod support;

use std::time::Duration;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

async fn setup(extra: &str) -> (Fake, Sf) {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&format!(
        "{}{extra}",
        regs(&fake, &["docker.io", "ghcr.io"])
    ))
    .await;
    (fake, sf)
}

async fn fill(sf: &Sf, fake: &Fake, data: &[u8]) -> String {
    let d = fake.add_blob(data, Mode::Plain);
    let (s, _, b) = get(&blob_url(sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!((s, b.len()), (200, data.len()));
    drain(sf).await;
    d
}

async fn present(sf: &Sf, d: &str) -> bool {
    cache(sf).db.get(d).await.unwrap().is_some()
}

#[tokio::test]
async fn c1_eligibility() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let yaml = format!(
        "registries:\n  docker.io: {{endpoint: \"{}\", cache: false}}\n",
        fake.url
    );
    let sf = start(&yaml).await;
    let d = fake.add_blob(&bytes(3000, 3), Mode::Plain);
    get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    drain(&sf).await;
    assert!(sf.access_for("/blobs/").contains("cache=bypass"));
    assert!(!present(&sf, &d).await);

    let off = start(&format!("{}cache: false\n", regs(&fake, &["docker.io"]))).await;
    get(&blob_url(&off, "library/a", &d, "docker.io"), None).await;
    assert!(off.access_for("/blobs/").contains("cache=- send=-"));
}

#[tokio::test]
async fn c2_hits_with_ranges_and_head() {
    let (fake, sf) = setup("").await;
    let data = bytes(10_000, 7);
    let d = fill(&sf, &fake, &data).await;
    fake.clear();
    let url = blob_url(&sf, "library/a", &d, "docker.io");
    let (s, h, b) = get(&url, None).await;
    assert_eq!((s, &b[..]), (200, &data[..]));
    assert_eq!(hv(&h, "content-type"), "application/octet-stream");
    assert_eq!(hv(&h, "content-length"), "10000");
    assert_eq!(hv(&h, "docker-content-digest"), d);
    assert_eq!(hv(&h, "accept-ranges"), "bytes");
    assert_eq!(hv(&h, "etag"), format!("\"{d}\""));
    assert!(sf.access_for("/blobs/").contains("cache=hit"));

    let range = |r: &'static str| {
        let url = url.clone();
        async move {
            let res = client().get(url).header("range", r).send().await.unwrap();
            (
                res.status().as_u16(),
                hv(res.headers(), "content-range").to_string(),
                res.bytes().await.unwrap(),
            )
        }
    };
    let (s, cr, b) = range("bytes=10-19").await;
    assert_eq!(
        (s, cr.as_str(), &b[..]),
        (206, "bytes 10-19/10000", &data[10..20])
    );
    let (s, cr, b) = range("bytes=-5").await;
    assert_eq!(
        (s, cr.as_str(), &b[..]),
        (206, "bytes 9995-9999/10000", &data[9995..])
    );
    let (s, cr, b) = range("bytes=9990-").await;
    assert_eq!(
        (s, cr.as_str(), &b[..]),
        (206, "bytes 9990-9999/10000", &data[9990..])
    );
    let (s, cr, _) = range("bytes=20000-").await;
    assert_eq!((s, cr.as_str()), (416, "bytes */10000"));
    let (s, _, b) = range("bytes=0-1,5-6").await;
    assert_eq!((s, b.len()), (200, 10_000));

    let r = client().head(&url).send().await.unwrap();
    assert_eq!(
        (r.status().as_u16(), hv(r.headers(), "content-length")),
        (200, "10000")
    );
    assert!(r.bytes().await.unwrap().is_empty());
    assert!(
        fake.requests().is_empty(),
        "hits never contact the upstream"
    );
    let users = cache(&sf).db.users(&d).await.unwrap();
    assert_eq!(users, [("docker.io".to_string(), "library/a".to_string())]);
}

#[tokio::test]
async fn c3_missing_object_is_a_miss() {
    let (fake, sf) = setup("").await;
    let data = bytes(5000, 3);
    let d = fill(&sf, &fake, &data).await;
    obj_delete(&sf, &d).await;
    fake.clear();
    let (s, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!((s, &b[..]), (200, &data[..]));
    assert_eq!(fake.count(Some("GET"), "/blobs/"), 1);
    assert!(sf.access_for("/blobs/").contains("cache=miss"));
    drain(&sf).await;
    assert!(obj_exists(&sf, &d).await, "fetched again and stored");
}

#[tokio::test]
async fn c4_corrupt_blobs_are_streamed_but_never_committed() {
    let (fake, sf) = setup("").await;
    let data = bytes(5000, 3);
    let d = fake.add_blob(&data, Mode::Corrupt);
    let (s, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!(s, 200);
    assert_eq!(b.len(), data.len());
    assert_ne!(&b[..], &data[..]);
    drain(&sf).await;
    assert!(!present(&sf, &d).await);
    assert!(!obj_exists(&sf, &d).await);
    assert!(
        sf.lines()
            .iter()
            .any(|l| l.contains("not stored") && l.contains("digest mismatch"))
    );
    let partial: Vec<_> = std::fs::read_dir(cache(&sf).store.staging_dir())
        .unwrap()
        .collect();
    assert!(partial.is_empty(), "staging file removed");
}

#[tokio::test]
async fn c5_head_and_range_misses_are_not_cached() {
    let (fake, sf) = setup("").await;
    let data = bytes(5000, 3);
    let d = fake.add_blob(&data, Mode::Plain);
    let url = blob_url(&sf, "library/a", &d, "docker.io");
    assert_eq!(client().head(&url).send().await.unwrap().status(), 200);
    let r = client()
        .get(&url)
        .header("range", "bytes=0-99")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.bytes().await.unwrap().len(), 100);
    drain(&sf).await;
    assert!(!present(&sf, &d).await);
    assert!(sf.access_for("/blobs/").contains("cache=bypass"));
}

#[tokio::test]
async fn c6_single_flight_and_leader_survives_disconnect() {
    let (fake, sf) = setup("").await;
    fake.set_slow_ms(100);
    let data = bytes(80_000, 3);
    let d = fake.add_blob(&data, Mode::Slow);
    let url = blob_url(&sf, "library/a", &d, "docker.io");
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let u = url.clone();
        tasks.push(tokio::spawn(async move { get(&u, None).await }));
    }
    for t in tasks {
        let (s, _, b) = t.await.unwrap();
        assert_eq!((s, &b[..]), (200, &data[..]));
    }
    assert_eq!(
        fake.count(Some("GET"), "/blobs/"),
        1,
        "one upstream download"
    );
    drain(&sf).await;
    assert!(present(&sf, &d).await);

    // The client leaves right after the headers; the download still completes.
    let d2 = fake.add_blob(&bytes(80_000, 5), Mode::Slow);
    let res = client()
        .get(blob_url(&sf, "library/a", &d2, "docker.io"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    drop(res);
    drain(&sf).await;
    assert!(present(&sf, &d2).await);
}

#[tokio::test]
async fn c7_staging_is_cleared_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config_in("", dir.path());
    let staging = sailfish::cache::store::Store::new(&cfg.cache.as_ref().unwrap().storage)
        .unwrap()
        .staging_dir();
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("leftover"), b"x").unwrap();
    let sf = start_cfg(cfg, dir, false, sailfish::server::HEADER_READ_TIMEOUT).await;
    assert!(!staging.join("leftover").exists());
    assert!(staging.is_dir());
    assert_eq!(cache(&sf).store.staging_dir(), staging);
}

#[tokio::test]
async fn c8_metadata_and_persisted_counters() {
    let (fake, sf) = setup("").await;
    let d = fill(&sf, &fake, &bytes(4000, 3)).await;
    get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    let c = cache(&sf);
    let row = c.db.get(&d).await.unwrap().unwrap();
    assert_eq!((row.size, row.media_type), (4000, None));
    c.flush_stats().await;
    let stats = c.db.stats().await.unwrap();
    let find = |o: &str| {
        stats
            .iter()
            .find(|r| r.kind == "blob" && r.outcome == o)
            .map(|r| (r.requests, r.bytes))
    };
    assert_eq!(find("miss"), Some((1, 4000)));
    assert_eq!(find("hit"), Some((1, 4000)));
}

#[tokio::test]
async fn c9_objects_are_shared_across_registries() {
    let (fake, sf) = setup("").await;
    let d = fill(&sf, &fake, &bytes(4000, 3)).await;
    fake.clear();
    let (s, _, _) = get(&blob_url(&sf, "other/repo", &d, "ghcr.io"), None).await;
    assert_eq!(s, 200);
    assert!(fake.requests().is_empty());
    let mut users = cache(&sf).db.users(&d).await.unwrap();
    users.sort();
    assert_eq!(users.len(), 2);
}

#[tokio::test]
async fn c10_manifests_by_digest_are_cached() {
    let (fake, sf) = setup("").await;
    let img = fake.add_image("library/alpine", "latest");
    let (s, _, b) = get(&sf.u("/v2/library/alpine/manifests/latest"), None).await;
    assert_eq!((s, sha256(&b)), (200, img.index.clone()));
    let row = cache(&sf).db.get(&img.index).await.unwrap().unwrap();
    assert_eq!(row.media_type.as_deref(), Some(OCI_INDEX));
    fake.clear();

    let (s, h, b) = get(
        &sf.u(&format!("/v2/library/alpine/manifests/{}", img.index)),
        None,
    )
    .await;
    assert_eq!((s, sha256(&b)), (200, img.index.clone()));
    assert_eq!(hv(&h, "content-type"), OCI_INDEX);
    assert_eq!(hv(&h, "docker-content-digest"), img.index);
    let r = client()
        .head(sf.u(&format!("/v2/library/alpine/manifests/{}", img.index)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(fake.requests().is_empty(), "digest hits never go upstream");
    assert!(sf.access_for(&img.index).contains("cache=hit"));

    // A platform manifest fetched by digest: a miss, then a hit.
    let m = &img.manifests[0];
    get(&sf.u(&format!("/v2/library/alpine/manifests/{m}")), None).await;
    get(&sf.u(&format!("/v2/library/alpine/manifests/{m}")), None).await;
    assert_eq!(fake.count(None, m), 1);

    // Tags always go upstream.
    get(&sf.u("/v2/library/alpine/manifests/latest"), None).await;
    assert_eq!(fake.count(None, "/manifests/latest"), 1);

    // A cached layer is never served as a manifest.
    let d = fill(&sf, &fake, &bytes(3000, 9)).await;
    let (s, _, _) = get(&sf.u(&format!("/v2/library/alpine/manifests/{d}")), None).await;
    assert_eq!(s, 404);
}

// ---------------------------------------------------------------------------
// Cleanup

#[tokio::test]
async fn e1_lru_eviction_down_to_90_percent() {
    let (fake, sf) = setup("cache: {max_size: 20KB}\n").await;
    cache(&sf).set_serve_grace(Duration::ZERO);
    let a = fill(&sf, &fake, &bytes(8000, 3)).await;
    let b = fill(&sf, &fake, &bytes(8000, 5)).await;
    cache(&sf).db.set_last_used(&a, 1000).await.unwrap();
    cache(&sf).db.set_last_used(&b, 2000).await.unwrap();
    let c = fill(&sf, &fake, &bytes(8000, 7)).await;
    assert!(!present(&sf, &a).await, "least recently used goes first");
    assert!(!obj_exists(&sf, &a).await);
    assert!(
        present(&sf, &b).await && present(&sf, &c).await,
        "stops at 90 %"
    );
    assert_eq!(
        sf.app
            .metrics
            .get("cache_evictions_total", &[("reason", "max_size")]),
        1.0
    );
}

#[tokio::test]
async fn e2_max_age() {
    let (fake, sf) = setup("cache: {max_age: 1m}\n").await;
    cache(&sf).set_serve_grace(Duration::ZERO);
    let old = fill(&sf, &fake, &bytes(3000, 3)).await;
    let fresh = fill(&sf, &fake, &bytes(3000, 5)).await;
    cache(&sf)
        .db
        .set_last_used(&old, sailfish::util::now_ms() - 120_000)
        .await
        .unwrap();
    cache(&sf).sweep().await;
    assert!(!present(&sf, &old).await);
    assert!(present(&sf, &fresh).await);

    let (fake, sf) = setup("cache: {max_age: 0}\n").await;
    cache(&sf).set_serve_grace(Duration::ZERO);
    let d = fill(&sf, &fake, &bytes(3000, 3)).await;
    cache(&sf).db.set_last_used(&d, 1).await.unwrap();
    cache(&sf).sweep().await;
    assert!(present(&sf, &d).await, "max_age: 0 never expires");
}

#[tokio::test]
async fn e3_sweep_runs_at_startup() {
    let (fake, sf) = setup("cache: {max_age: 1m}\n").await;
    cache(&sf).set_serve_grace(Duration::ZERO);
    let d = fill(&sf, &fake, &bytes(3000, 3)).await;
    cache(&sf).db.set_last_used(&d, 1).await.unwrap();
    sf.app.start_background();
    for _ in 0..50 {
        if !present(&sf, &d).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("startup sweep did not run");
}

#[tokio::test]
async fn e4_rows_go_before_objects() {
    let (fake, sf) = setup("").await;
    let d = fill(&sf, &fake, &bytes(3000, 3)).await;
    cache(&sf).remove_blob(&d).await.unwrap();
    assert!(!present(&sf, &d).await);
    assert!(!obj_exists(&sf, &d).await);
    // A row whose object cannot be deleted leaves an orphan, never a dangling row.
    let d2 = fill(&sf, &fake, &bytes(3000, 5)).await;
    obj_delete(&sf, &d2).await;
    cache(&sf).remove_blob(&d2).await.unwrap();
    assert!(!present(&sf, &d2).await);
}

#[tokio::test]
async fn e5_old_orphans_are_removed() {
    let (fake, sf) = setup("").await;
    let c = cache(&sf);
    let kept = fill(&sf, &fake, &bytes(3000, 3)).await;
    let orphan = sha256(b"orphan object");
    c.store
        .write_object(&orphan, b"orphan object")
        .await
        .unwrap();
    c.sweep().await;
    assert!(obj_exists(&sf, &orphan).await, "less than an hour old");
    // Every object counts as old now (storage clocks may run a little ahead).
    c.set_orphan_grace_ms(-60_000);
    c.set_serve_grace(Duration::ZERO);
    c.sweep().await;
    assert!(!obj_exists(&sf, &orphan).await);
    assert!(
        obj_exists(&sf, &kept).await,
        "objects with a row are never orphans"
    );
}

#[tokio::test]
async fn e6_objects_in_use_are_skipped() {
    let (fake, sf) = setup("cache: {max_age: 1m}\n").await;
    let d = fill(&sf, &fake, &bytes(3000, 3)).await;
    cache(&sf).db.set_last_used(&d, 1).await.unwrap();
    cache(&sf).sweep().await;
    assert!(present(&sf, &d).await, "served moments ago");
    cache(&sf).set_serve_grace(Duration::ZERO);
    cache(&sf).sweep().await;
    assert!(!present(&sf, &d).await);
}

// ---------------------------------------------------------------------------
// Zero-copy hits

async fn zc_setup(extra: &str) -> (Fake, Sf) {
    let fake = Fake::start(Scheme::None, &[]).await;
    let yaml = format!("{}{extra}", regs(&fake, &["docker.io"]));
    let sf = start_with(&yaml, tempfile::tempdir().unwrap(), true).await;
    (fake, sf)
}

#[tokio::test]
async fn z1_large_hits_use_sendfile_small_ones_copy() {
    let (fake, sf) = zc_setup("").await;
    if !local(&sf) {
        eprintln!("skipped: zero-copy needs local storage ({})", backends());
        return;
    }
    let big = bytes(300_000, 7);
    let small = bytes(1000, 3);
    let db = fill(&sf, &fake, &big).await;
    let ds = fill(&sf, &fake, &small).await;
    let (s, _, b) = get(&blob_url(&sf, "library/a", &db, "docker.io"), None).await;
    assert_eq!((s, &b[..]), (200, &big[..]));
    assert!(sf.access_for(&db).contains("cache=hit send=sendfile"));
    let (s, _, b) = get(&blob_url(&sf, "library/a", &ds, "docker.io"), None).await;
    assert_eq!((s, &b[..]), (200, &small[..]));
    assert!(sf.access_for(&ds).contains("cache=hit send=copy"));
    // Misses are hashed, so they never use sendfile.
    assert!(
        sf.access()
            .iter()
            .filter(|l| l.contains("cache=miss"))
            .all(|l| l.contains("send=-"))
    );
}

#[tokio::test]
async fn z2_keep_alive_and_ranges_on_one_connection() {
    let (fake, sf) = zc_setup("").await;
    let big = bytes(300_000, 7);
    let d = fill(&sf, &fake, &big).await;
    let c = client();
    let url = blob_url(&sf, "library/a", &d, "docker.io");
    for _ in 0..3 {
        let b = c.get(&url).send().await.unwrap().bytes().await.unwrap();
        assert_eq!(&b[..], &big[..]);
        let r = c
            .get(&url)
            .header("range", "bytes=1000-200999")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 206);
        assert_eq!(&r.bytes().await.unwrap()[..], &big[1000..201_000]);
        assert_eq!(
            c.get(sf.u("/healthz"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok\n"
        );
    }
}

fn split_response(buf: &[u8]) -> (String, &[u8], &[u8]) {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header end")
        + 4;
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let len: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(|v| v.trim().parse().unwrap())
        })
        .expect("content-length");
    (head, &buf[end..end + len], &buf[end + len..])
}

#[tokio::test]
async fn z3_pipelined_requests_and_disconnects() {
    let (fake, sf) = zc_setup("").await;
    let big = bytes(300_000, 7);
    let d = fill(&sf, &fake, &big).await;
    let path = format!("/v2/library/a/blobs/{d}?ns=docker.io");

    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", sf.port))
        .await
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\n\r\nGET /healthz HTTP/1.1\r\nHost: x\r\n\r\nGET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (h1, b1, rest) = split_response(&buf);
    let (h2, b2, rest) = split_response(rest);
    let (h3, b3, rest) = split_response(rest);
    assert!(
        h1.starts_with("HTTP/1.1 200")
            && h2.starts_with("HTTP/1.1 200")
            && h3.starts_with("HTTP/1.1 200")
    );
    assert_eq!((b1, b2, b3), (&big[..], &b"ok\n"[..], &big[..]));
    assert!(rest.is_empty());

    // A client that leaves mid-body breaks nothing for the next one.
    for _ in 0..3 {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", sf.port))
            .await
            .unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut part = vec![0u8; 1000];
        s.read_exact(&mut part).await.unwrap();
        drop(s);
    }
    let (st, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!((st, &b[..]), (200, &big[..]));
}

#[tokio::test]
async fn z4_zero_copy_can_be_switched_off() {
    let (fake, sf) = zc_setup("cache: {zero_copy: false}\n").await;
    let big = bytes(300_000, 7);
    let d = fill(&sf, &fake, &big).await;
    let (_, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!(&b[..], &big[..]);
    assert!(sf.access_for(&d).contains("cache=hit send=copy"));
}

#[tokio::test]
async fn z5_bytes_match_the_stored_object_on_every_path() {
    let (fake, sf) = zc_setup("").await;
    let big = bytes(1_000_000, 13);
    let d = fill(&sf, &fake, &big).await;
    let stored = obj_bytes(&sf, &d).await;
    assert_eq!(stored, big);
    let url = blob_url(&sf, "library/a", &d, "docker.io");
    for (range, want) in [
        (None, &big[..]),
        (Some("bytes=-70000"), &big[930_000..]),
        (Some("bytes=65535-131071"), &big[65_535..131_072]),
    ] {
        let mut r = client().get(&url);
        if let Some(h) = range {
            r = r.header("range", h);
        }
        let b = r.send().await.unwrap().bytes().await.unwrap();
        assert_eq!(&b[..], want, "{range:?}");
    }
    if cfg!(target_os = "linux") && local(&sf) {
        assert!(sf.access_for(&d).contains("send=sendfile"));
    }
}
