//! Upstream authorization (U3–U5) and redirects (D1–D4).

mod support;

use support::*;

#[tokio::test]
async fn u3_bearer_challenge_is_answered_and_retried_once() {
    let fake = Fake::start(Scheme::Bearer, &[]).await;
    let sf = start(&regs(&fake, &["docker.io"])).await;
    fake.add_image("library/alpine", "latest");
    let (s, _, _) = get(&sf.u("/v2/library/alpine/manifests/latest"), None).await;
    assert_eq!(s, 200);
    let reqs = fake.requests();
    let paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/v2/library/alpine/manifests/latest",
            "/token",
            "/v2/library/alpine/manifests/latest"
        ]
    );
    assert_eq!(
        reqs[1].query,
        "service=fake&scope=repository%3Alibrary%2Falpine%3Apull"
    );
    assert!(
        reqs[1].header("authorization").is_none(),
        "anonymous without auth"
    );
    assert_eq!(reqs[2].header("authorization"), Some("Bearer anon"));
}

#[tokio::test]
async fn u3_upstream_credentials_and_basic_challenges() {
    let fake = Fake::start(Scheme::Bearer, &[("up", "uppass")]).await;
    let yaml = format!(
        "{USERS}registries:\n  docker.io:\n    endpoint: \"{}\"\n    auth: {{username: up, password: uppass}}\n",
        fake.url
    );
    let sf = start(&yaml).await;
    let t = token(&sf, "node", "node-password").await;
    fake.add_manifest(
        "private/app",
        Some("1"),
        &serde_json::json!({"schemaVersion": 2}),
        "application/json",
    );
    assert_eq!(
        get(&sf.u("/v2/private/app/manifests/1"), Some(&t)).await.0,
        200
    );
    let tok = fake
        .requests()
        .into_iter()
        .find(|r| r.path == "/token")
        .unwrap();
    assert!(tok.header("authorization").unwrap().starts_with("Basic "));

    let basic = Fake::start(Scheme::Basic, &[("up", "uppass")]).await;
    let yaml = format!(
        "{USERS}registries:\n  docker.io:\n    endpoint: \"{}\"\n    auth: {{username: up, password: uppass}}\n",
        basic.url
    );
    let sf = start(&yaml).await;
    let t = token(&sf, "node", "node-password").await;
    basic.add_manifest(
        "a/b",
        Some("1"),
        &serde_json::json!({"schemaVersion": 2}),
        "application/json",
    );
    assert_eq!(get(&sf.u("/v2/a/b/manifests/1"), Some(&t)).await.0, 200);
    assert_eq!(basic.requests().len(), 2, "401, then Basic retry");
}

#[tokio::test]
async fn u4_upstream_tokens_are_cached_per_repository_and_identity() {
    let fake = Fake::start(Scheme::Bearer, &[]).await;
    let sf = start(&format!("{}cache: false\n", regs(&fake, &["docker.io"]))).await;
    fake.add_image("library/alpine", "latest");
    for _ in 0..3 {
        get(&sf.u("/v2/library/alpine/manifests/latest"), None).await;
    }
    assert_eq!(fake.count(None, "/token"), 1);
    get(&sf.u("/v2/library/other/tags/list"), None).await;
    assert_eq!(
        fake.count(None, "/token"),
        2,
        "another repository needs its own token"
    );

    // A token with less than 30 s left is used once and not cached.
    fake.set_token_ttl(20);
    fake.clear();
    get(&sf.u("/v2/library/third/tags/list"), None).await;
    get(&sf.u("/v2/library/third/tags/list"), None).await;
    assert_eq!(fake.count(None, "/token"), 2);
}

#[tokio::test]
async fn u5_wrong_credentials_surface_as_upstream_errors() {
    let fake = Fake::start(Scheme::Bearer, &[("up", "uppass")]).await;
    let yaml = format!(
        "{USERS}registries:\n  docker.io:\n    endpoint: \"{}\"\n    auth: {{username: up, password: wrong}}\n",
        fake.url
    );
    let sf = start(&yaml).await;
    let t = token(&sf, "node", "node-password").await;
    fake.add_image("library/alpine", "latest");
    let (s, h, _) = get(&sf.u("/v2/library/alpine/manifests/latest"), Some(&t)).await;
    assert_eq!(s, 401, "even a public image fails with wrong credentials");
    assert!(h.get("www-authenticate").is_none());
    assert!(
        sf.lines()
            .iter()
            .any(|l| l.contains("[Token] docker.io: token endpoint 127.0.0.1 answered 401 for up"))
    );
}

#[tokio::test]
async fn d1_direct_redirects_go_to_the_client() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let yaml = format!(
        "registries:\n  docker.io:\n    endpoint: \"{}\"\n    direct: [\"*.direct.test\"]\ncache: false\n",
        fake.url
    );
    let sf = start(&yaml).await;
    let d = fake.add_blob(&bytes(5000, 3), Mode::Direct);
    let (s, h, _) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!(s, 307);
    assert_eq!(hv(&h, "location"), format!("https://cdn.direct.test/{d}"));
}

#[tokio::test]
async fn d2_other_redirects_are_followed() {
    let fake = Fake::start(Scheme::Bearer, &[]).await;
    let sf = start(&format!("{}cache: false\n", regs(&fake, &["docker.io"]))).await;
    let data = bytes(5000, 3);
    let d = fake.add_blob(&data, Mode::Redirect);
    let (s, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!((s, &b[..]), (200, &data[..]));
    let cdn = fake
        .requests()
        .into_iter()
        .find(|r| r.path.starts_with("/cdn/"))
        .unwrap();
    assert_eq!(
        cdn.header("authorization"),
        Some("Bearer anon"),
        "same origin keeps the token"
    );

    fake.clear();
    fake.set_mode(&d, Mode::RedirectAbs);
    let r = client()
        .get(blob_url(&sf, "library/a", &d, "docker.io"))
        .header("range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    let cdn = fake
        .requests()
        .into_iter()
        .find(|r| r.path.starts_with("/cdn/"))
        .unwrap();
    assert!(
        cdn.header("authorization").is_none(),
        "another host never gets the token"
    );
    assert_eq!(cdn.header("range"), Some("bytes=0-9"));

    fake.set_mode(&d, Mode::Loop);
    let (s, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!(s, 502);
    assert_eq!(
        json(&b)["errors"][0]["message"],
        "too many upstream redirects"
    );
}

#[tokio::test]
async fn d3_direct_patterns() {
    use sailfish::config::from_value;
    let c = from_value(
        &serde_json::json!({"registries": {"docker.io": {"direct": ["cdn.example.com", "*.r2.example.net"]}}}),
        vec![],
    )
    .unwrap();
    let r = c.registry("docker.io").unwrap();
    assert!(r.is_direct_host("cdn.example.com"));
    assert!(r.is_direct_host("CDN.example.com"));
    assert!(!r.is_direct_host("x.cdn.example.com"));
    assert!(r.is_direct_host("a.r2.example.net"));
    assert!(r.is_direct_host("a.b.r2.example.net"));
    assert!(!r.is_direct_host("r2.example.net"));
    assert!(!r.is_direct_host("evilr2.example.net"));
    for bad in ["https://x.com", "x.com:443", "*.", "a/b"] {
        assert!(
            from_value(
                &serde_json::json!({"registries": {"docker.io": {"direct": [bad]}}}),
                vec![]
            )
            .is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn d4_cache_hits_never_contact_the_upstream() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let yaml = format!(
        "registries:\n  docker.io:\n    endpoint: \"{}\"\n    direct: [\"*.direct.test\"]\n",
        fake.url
    );
    let sf = start(&yaml).await;
    let data = bytes(5000, 3);
    let d = fake.add_blob(&data, Mode::Plain);
    get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    drain(&sf).await;
    fake.set_mode(&d, Mode::Direct);
    fake.clear();
    let (s, _, b) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!((s, &b[..]), (200, &data[..]));
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn u3_redirects_to_private_addresses_are_refused_for_https_registries() {
    use sailfish::upstream::safe_target;
    let c = sailfish::config::from_value(
        &serde_json::json!({"registries": {"docker.io": {}}}),
        vec![],
    )
    .unwrap();
    let reg = c.registry("docker.io").unwrap();
    let base = reqwest::Url::parse("https://registry-1.docker.io/v2/x").unwrap();
    assert!(safe_target("https://cdn.example.com/a", &base, reg).is_some());
    assert!(safe_target("/relative", &base, reg).is_some());
    for bad in [
        "http://cdn.example.com/a",
        "https://127.0.0.1/a",
        "https://10.1.2.3/",
        "https://[::1]/",
        "https://localhost/",
        "https://u:p@x.com/",
    ] {
        assert!(safe_target(bad, &base, reg).is_none(), "{bad}");
    }
}
