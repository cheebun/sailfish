//! Access log (O1–O4), startup line (O5), metrics (O7) and runtime (T1–T3).

mod support;

use std::net::IpAddr;
use std::time::Duration;

use sailfish::accesslog::{classify, resolve_client};
use sailfish::util::Cidr;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn o1_one_access_line_per_request() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&regs(&fake, &["docker.io"])).await;
    let d = fake.add_blob(&bytes(2000, 3), Mode::Plain);
    let r = client()
        .get(blob_url(&sf, "library/a", &d, "docker.io"))
        .header("user-agent", "containerd/2.1")
        .send()
        .await
        .unwrap();
    r.bytes().await.unwrap();
    let line = sf.access_for("/blobs/");
    assert!(
        line.starts_with(
            "access ip=127.0.0.1 fam=IPv4 user=- method=GET path=/v2/library/a/blobs/sha256:"
        ),
        "{line}"
    );
    assert!(line.contains(" ns=docker.io status=200 dur="), "{line}");
    assert!(
        line.contains(" cat=blob cache=miss send=- ua=\"containerd/2.1\""),
        "{line}"
    );
    get(&sf.u("/healthz"), None).await;
    assert!(
        sf.access_for("/healthz")
            .contains("cat=health cache=- send=-")
    );
    assert_eq!(sf.access().len(), 2);
}

#[tokio::test]
async fn o1_request_classes() {
    assert_eq!(classify("/auth/token"), "auth");
    assert_eq!(classify("/v2/"), "v2ping");
    assert_eq!(classify("/v2/a/b/manifests/latest"), "manifest");
    assert_eq!(classify("/v2/a/blobs/sha256:x"), "blob");
    assert_eq!(classify("/v2/a/tags/list"), "tags");
    assert_eq!(classify("/readyz"), "health");
    assert_eq!(classify("/.env"), "other");
    assert_eq!(classify("/v2/_catalog"), "other");
}

#[test]
fn o2_client_address_from_trusted_proxies() {
    let lo: Vec<Cidr> = ["127.0.0.1/32", "::1/128"]
        .iter()
        .map(|s| Cidr::parse(s).unwrap())
        .collect();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let r = resolve_client(ip("::ffff:10.0.0.5"), None, &lo);
    assert_eq!((r.ip, r.via), (ip("10.0.0.5"), None));
    let r = resolve_client(ip("127.0.0.1"), Some("1.1.1.1, 2.2.2.2:443"), &lo);
    assert_eq!((r.ip, r.via), (ip("2.2.2.2"), Some(ip("127.0.0.1"))));
    let r = resolve_client(ip("127.0.0.1"), Some("[2001:db8::1]:8080"), &lo);
    assert_eq!(r.ip, ip("2001:db8::1"));
    let r = resolve_client(ip("127.0.0.1"), Some("2001:db8::2"), &lo);
    assert_eq!(r.ip, ip("2001:db8::2"));
    let r = resolve_client(ip("127.0.0.1"), Some("garbage"), &lo);
    assert_eq!((r.ip, r.via), (ip("127.0.0.1"), None));
    let r = resolve_client(ip("8.8.8.8"), Some("1.2.3.4"), &lo);
    assert_eq!(
        (r.ip, r.via),
        (ip("8.8.8.8"), None),
        "untrusted peers cannot forge"
    );
}

#[tokio::test]
async fn o2_access_log_shows_the_forwarded_client() {
    let sf = start("").await;
    client()
        .get(sf.u("/healthz"))
        .header("x-forwarded-for", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert!(
        sf.access_for("/healthz")
            .starts_with("access ip=203.0.113.9 via=127.0.0.1 fam=IPv4")
    );
}

#[tokio::test]
async fn o3_fields_are_sanitised_and_capped() {
    let sf = start("").await;
    let long = "a".repeat(400);
    client()
        .get(sf.u(&format!("/{long}")))
        .header("user-agent", format!("x\"y{}", "u".repeat(200)))
        .send()
        .await
        .unwrap();
    let line = sf.access_for("/aaa");
    assert!(line.contains(&format!("path=/{}...", "a".repeat(255))));
    assert!(line.contains("ua=\"x'y"));
    assert!(!line.contains(&"u".repeat(100)));
    let e = sailfish::accesslog::sanitize("a\nb\r\x1bc", 10);
    assert_eq!(e, "abc");
}

#[tokio::test]
async fn o4_secrets_and_query_strings_are_never_logged() {
    let fake = Fake::start(Scheme::Bearer, &[("up", "upstream-secret")]).await;
    let yaml = format!(
        "{USERS}registries:\n  docker.io:\n    endpoint: \"{}\"\n    auth: {{username: up, password: upstream-secret}}\nlog_level: debug\n",
        fake.url
    );
    let sf = start(&yaml).await;
    sf.log.set_level(sailfish::log::Level::Trace);
    let t = token(&sf, "node", "node-password").await;
    let d = fake.add_blob(&bytes(1000, 3), Mode::Redirect);
    get(
        &sf.u(&format!(
            "/v2/library/a/blobs/{d}?ns=docker.io&X-Amz-Signature=sekrit"
        )),
        Some(&t),
    )
    .await;
    let _ = client()
        .get(sf.u("/auth/token?password=query-secret"))
        .basic_auth("node", Some("node-password"))
        .send()
        .await;
    drain(&sf).await;
    let all = sf.lines().join("\n");
    for s in [
        "node-password",
        "upstream-secret",
        "sekrit",
        "query-secret",
        &t,
        "Bearer anon",
        "Basic ",
    ] {
        assert!(!all.contains(s), "{s} leaked into the log");
    }
}

#[tokio::test]
async fn o5_startup_line_has_no_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config_in(
        "users: [{username: node1, password: \"supersecret1\"}]\ntoken_secret: \"0123456789abcdef0123456789abcdef\"\nregistries:\n  docker.io: {auth: {username: u, password: upw-secret}, direct: [cdn.x.com]}\n  ghcr.io: {cache: false}\n",
        dir.path(),
    );
    let line = sailfish::startup::startup_line(&cfg, Some((3, 1048576)));
    assert!(line.starts_with(&format!("sailfish {}", sailfish::VERSION)));
    assert!(line.contains("Auth:       1 users, tokens 15m"));
    assert!(line.contains("docker.io(auth,direct=1) ghcr.io(no-cache)"));
    assert!(line.contains("3 objects / 1.0 MiB, max 10GiB, age 7d, zero-copy on"));
    for s in ["supersecret1", "0123456789abcdef", "upw-secret"] {
        assert!(!line.contains(s));
    }
}

#[tokio::test]
async fn o7_metrics_off_by_default_and_restricted() {
    let off = start("").await;
    assert_eq!(get(&off.u("/metrics"), None).await.0, 404);

    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&format!("{}metrics: true\n", regs(&fake, &["docker.io"]))).await;
    let d = fake.add_blob(&bytes(2000, 3), Mode::Plain);
    get(&blob_url(&sf, "library/secret-repo", &d, "docker.io"), None).await;
    drain(&sf).await;
    get(&blob_url(&sf, "library/secret-repo", &d, "docker.io"), None).await;
    let (s, h, b) = get(&sf.u("/metrics"), None).await;
    assert_eq!(s, 200);
    assert!(hv(&h, "content-type").starts_with("text/plain; version=0.0.4"));
    let text = String::from_utf8(b.to_vec()).unwrap();
    assert!(
        text.contains("sailfish_cache_requests_total{kind=\"blob\",outcome=\"hit\"} 1"),
        "{text}"
    );
    assert!(text.contains("sailfish_cache_requests_total{kind=\"blob\",outcome=\"miss\"} 1"));
    assert!(text.contains("sailfish_http_requests_total{cat=\"blob\",code=\"2xx\"} 2"));
    assert!(text.contains("sailfish_cache_objects{kind=\"blob\"} 1"));
    assert!(text.contains("sailfish_cache_max_size_bytes 10737418240"));
    assert!(!text.contains("secret-repo"), "M4: no repository names");

    let deny = start("metrics: {enabled: true, allow: [\"10.0.0.0/8\"]}\n").await;
    assert_eq!(get(&deny.u("/metrics"), None).await.0, 403);
    let r = client()
        .get(deny.u("/metrics"))
        .header("x-forwarded-for", "10.1.1.1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "allow applies after O2");
}

#[tokio::test]
async fn t1_plain_http_only() {
    let sf = start("").await;
    assert!(sf.url.starts_with("http://"));
    assert_eq!(get(&sf.u("/healthz"), None).await.0, 200);
}

#[tokio::test]
async fn t2_header_read_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config_in("", dir.path());
    let sf = start_cfg(cfg, dir, false, Duration::from_millis(300)).await;
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", sf.port))
        .await
        .unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    assert!(
        r.is_ok(),
        "the connection must be closed after the header timeout"
    );
}

#[tokio::test]
async fn t3_graceful_shutdown_drains_in_flight_requests() {
    let fake = Fake::start(Scheme::None, &[]).await;
    fake.set_slow_ms(200);
    let mut sf = start(&format!("{}cache: false\n", regs(&fake, &["docker.io"]))).await;
    let data = bytes(40_000, 3);
    let d = fake.add_blob(&data, Mode::Slow);
    let url = blob_url(&sf, "library/a", &d, "docker.io");
    let req = tokio::spawn(async move { get(&url, None).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    sf.signal_stop();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", sf.port))
            .await
            .is_err(),
        "no new connections"
    );
    let (s, _, b) = req.await.unwrap();
    assert_eq!((s, b.len()), (200, data.len()));
    sf.stop().await;
}

#[tokio::test]
async fn m1_metrics_endpoint_is_off_by_default() {
    let sf = start("").await;
    assert_eq!(get(&sf.u("/metrics"), None).await.0, 404);
    let on = start("metrics: true\n").await;
    assert_eq!(
        client()
            .head(on.u("/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client()
            .post(on.u("/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
}

#[tokio::test]
async fn m2_prometheus_text_format() {
    let sf = start(&format!("{USERS}metrics: true\n")).await;
    token(&sf, "node", "node-password").await;
    let (_, h, b) = get(&sf.u("/metrics"), None).await;
    assert_eq!(
        hv(&h, "content-type"),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let t = String::from_utf8(b.to_vec()).unwrap();
    assert!(t.contains("# TYPE sailfish_auth_token_requests_total counter"));
    assert!(t.contains("sailfish_auth_token_requests_total{result=\"issued\"} 1"));
    assert!(t.contains("# TYPE sailfish_cache_size_bytes gauge"));
    assert!(t.contains("sailfish_cache_downloads_in_progress 0"));
}

#[tokio::test]
async fn m3_only_allowed_clients_and_never_users() {
    let sf = start(&format!(
        "{USERS}metrics: {{enabled: true, allow: [\"192.0.2.0/24\"]}}\n"
    ))
    .await;
    assert_eq!(get(&sf.u("/metrics"), None).await.0, 403);
    let r = client()
        .get(sf.u("/metrics"))
        .header("x-forwarded-for", "192.0.2.7")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "no sailfish token needed");
}

#[tokio::test]
async fn m4_no_unbounded_labels() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&format!("{}metrics: true\n", regs(&fake, &["docker.io"]))).await;
    get(&sf.u("/v2/private/team-x/manifests/v1"), None).await;
    get(&sf.u("/v2/nope/manifests/latest?ns=unknown.example"), None).await;
    let (_, _, b) = get(&sf.u("/metrics"), None).await;
    let t = String::from_utf8(b.to_vec()).unwrap();
    assert!(
        !t.contains("team-x") && !t.contains("unknown.example") && !t.contains("v1\""),
        "{t}"
    );
}
