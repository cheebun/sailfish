//! Routes (R), registry selection (G), plain proxying (U1, U2, U6, U7).

mod support;

use serde_json::json;
use support::*;

async fn bearer_setup(extra: &str) -> (Fake, Sf) {
    let fake = Fake::start(Scheme::Bearer, &[]).await;
    let sf = start(&format!("{}{extra}", regs(&fake, &["docker.io"]))).await;
    (fake, sf)
}

#[tokio::test]
async fn r1_healthz_is_always_ok() {
    let sf = start(USERS).await;
    let (s, _, b) = get(&sf.u("/healthz"), None).await;
    assert_eq!(s, 200);
    assert_eq!(&b[..], b"ok\n");
}

#[tokio::test]
async fn r2_readyz_checks_the_database() {
    let sf = start("").await;
    assert_eq!(get(&sf.u("/readyz"), None).await.0, 200);
    cache(&sf).db.close().await;
    assert_eq!(get(&sf.u("/readyz"), None).await.0, 503);
    let off = start("cache: false\n").await;
    assert_eq!(get(&off.u("/readyz"), None).await.0, 200);
}

#[tokio::test]
async fn r3_token_endpoint_allows_get_and_post_only() {
    let sf = start(USERS).await;
    let r = client().put(sf.u("/auth/token")).send().await.unwrap();
    assert_eq!(r.status(), 405);
    assert_eq!(hv(r.headers(), "allow"), "GET, POST");
    assert_eq!(get(&sf.u("/auth/token"), None).await.0, 401);
}

#[tokio::test]
async fn r4_v2_ping_is_answered_locally() {
    let (fake, sf) = bearer_setup("").await;
    for p in ["/v2/", "/v2"] {
        let (s, h, b) = get(&sf.u(p), None).await;
        assert_eq!(s, 200);
        assert_eq!(&b[..], b"{}");
        assert_eq!(hv(&h, "content-type"), "application/json");
        assert_eq!(hv(&h, "docker-distribution-api-version"), "registry/2.0");
    }
    let r = client().head(sf.u("/v2/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(fake.requests().is_empty(), "/v2/ must never be proxied");
}

#[tokio::test]
async fn r5_manifests_are_proxied() {
    let (fake, sf) = bearer_setup("").await;
    let img = fake.add_image("library/alpine", "latest");
    let (s, h, b) = get(
        &sf.u("/v2/library/alpine/manifests/latest?ns=docker.io"),
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(sha256(&b), img.index);
    assert_eq!(hv(&h, "docker-content-digest"), img.index);
    let r = client()
        .head(sf.u("/v2/library/alpine/manifests/latest"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(fake.count(Some("HEAD"), "/manifests/latest") >= 1);
}

#[tokio::test]
async fn r6_blobs_are_proxied() {
    let (fake, sf) = bearer_setup("").await;
    let data = bytes(10_000, 7);
    let d = fake.add_blob(&data, Mode::Plain);
    let (s, _, b) = get(&blob_url(&sf, "library/alpine", &d, "docker.io"), None).await;
    assert_eq!(s, 200);
    assert_eq!(&b[..], &data[..]);
}

#[tokio::test]
async fn r7_tag_lists_pass_pagination_through() {
    let (fake, sf) = bearer_setup("").await;
    let (s, _, b) = get(
        &sf.u("/v2/library/alpine/tags/list?ns=docker.io&n=10&last=a"),
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(json(&b)["name"], "library/alpine");
    let r = fake
        .requests()
        .into_iter()
        .rfind(|r| r.path.ends_with("/tags/list"))
        .unwrap();
    assert_eq!(r.query, "n=10&last=a");
}

#[tokio::test]
async fn r8_other_methods_are_refused() {
    let sf = start("").await;
    let d = format!("sha256:{}", "a".repeat(64));
    let blob = format!("/v2/a/blobs/{d}");
    for (m, p) in [
        ("POST", "/v2/a/manifests/latest"),
        ("PUT", "/v2/a/manifests/latest"),
        ("DELETE", blob.as_str()),
        ("HEAD", "/v2/a/tags/list"),
        ("PATCH", "/v2/"),
    ] {
        let r = client()
            .request(reqwest::Method::from_bytes(m.as_bytes()).unwrap(), sf.u(p))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 405, "{m} {p}");
        if m != "HEAD" {
            assert_eq!(
                json(&r.bytes().await.unwrap())["errors"][0]["code"],
                "UNSUPPORTED"
            );
        }
    }
}

#[tokio::test]
async fn r9_other_v2_paths_are_unsupported() {
    let sf = start("").await;
    for p in [
        "/v2/_catalog",
        "/v2/a/blobs/uploads/",
        "/v2/a/referrers/sha256:abc",
        "/v2/a/tags",
    ] {
        let (s, _, b) = get(&sf.u(p), None).await;
        assert_eq!(s, 404, "{p}");
        assert_eq!(json(&b)["errors"][0]["code"], "UNSUPPORTED", "{p}");
    }
}

#[tokio::test]
async fn r10_other_paths_are_not_found() {
    let sf = start("").await;
    for p in ["/", "/foo", "/api/search", "/token"] {
        assert_eq!(get(&sf.u(p), None).await.0, 404, "{p}");
    }
}

#[tokio::test]
async fn r11_errors_use_the_distribution_shape() {
    let sf = start("").await;
    let (s, h, b) = get(&sf.u("/v2/a/manifests/latest?ns=evil.example"), None).await;
    assert_eq!(s, 403);
    assert_eq!(hv(&h, "docker-distribution-api-version"), "registry/2.0");
    assert_eq!(hv(&h, "content-type"), "application/json");
    let v = json(&b);
    assert_eq!(v["errors"][0]["code"], "DENIED");
    assert_eq!(
        v["errors"][0]["message"],
        "registry not allowed: evil.example"
    );
}

#[tokio::test]
async fn r12_names_tags_and_digests_are_validated() {
    let (fake, sf) = bearer_setup("").await;
    let (s, _, b) = get(&sf.u("/v2/Bad/manifests/latest"), None).await;
    assert_eq!(
        (s, json(&b)["errors"][0]["code"].clone()),
        (400, json!("NAME_INVALID"))
    );
    let (s, _, b) = get(&sf.u("/v2/a/manifests/-bad"), None).await;
    assert_eq!(
        (s, json(&b)["errors"][0]["code"].clone()),
        (400, json!("TAG_INVALID"))
    );
    let (s, _, b) = get(&sf.u("/v2/a/blobs/nodigest"), None).await;
    assert_eq!(
        (s, json(&b)["errors"][0]["code"].clone()),
        (400, json!("DIGEST_INVALID"))
    );
    // A well-formed non-sha256 digest is proxied, never cached.
    let (s, _, _) = get(&sf.u("/v2/library/a/blobs/sha512:abcd"), None).await;
    assert_eq!(s, 404);
    assert_eq!(
        fake.count(Some("GET"), "/blobs/sha512:abcd"),
        2,
        "challenge, then retry"
    );
    assert!(sf.access_for("sha512:abcd").contains("cache=-"));
}

#[tokio::test]
async fn r13_gate_runs_before_registry_selection() {
    let (fake, sf) = bearer_setup(USERS).await;
    let (s, h, _) = get(&sf.u("/v2/a/manifests/latest?ns=evil.example"), None).await;
    assert_eq!(s, 401);
    assert!(hv(&h, "www-authenticate").starts_with("Bearer "));
    let (s, _, _) = get(&sf.u("/v2/Bad/manifests/latest"), None).await;
    assert_eq!(s, 401);
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn g1_ns_selects_the_registry_and_aliases_fold() {
    let (fake, sf) = bearer_setup("").await;
    fake.add_image("library/alpine", "latest");
    for q in [
        "",
        "?ns=docker.io",
        "?ns=index.docker.io",
        "?ns=REGISTRY-1.DOCKER.IO",
    ] {
        let (s, _, _) = get(&sf.u(&format!("/v2/alpine/manifests/latest{q}")), None).await;
        assert_eq!(s, 200, "{q}");
    }
    let (s, _, b) = get(&sf.u("/v2/alpine/manifests/latest?ns=evil.example"), None).await;
    assert_eq!(s, 403);
    assert_eq!(
        json(&b)["errors"][0]["message"],
        "registry not allowed: evil.example"
    );
}

#[tokio::test]
async fn g2_registries_are_the_allow_list() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&regs(&fake, &["ghcr.io"])).await;
    assert_eq!(get(&sf.u("/v2/a/manifests/latest"), None).await.0, 403);
    assert_eq!(
        get(&sf.u("/v2/a/manifests/latest?ns=ghcr.io"), None)
            .await
            .0,
        404,
        "proxied, unknown upstream"
    );
    let empty = start("registries: {}\n").await;
    assert_eq!(
        get(&empty.u("/v2/a/manifests/latest?ns=ghcr.io"), None)
            .await
            .0,
        403
    );
    let defaults = sailfish::config::from_value(&json!({}), vec![]).unwrap();
    assert_eq!(defaults.registries.len(), 25);
    assert!(defaults.registries_from_defaults);
    assert!(defaults.registry("quay.io").is_some());
}

#[tokio::test]
async fn g3_upstream_base_url() {
    let c = sailfish::config::from_value(
        &json!({"registries": {"docker.io": {}, "quay.io": {}, "ghcr.io": {"endpoint": "http://10.0.0.1:5000/"}}}),
        vec![],
    )
    .unwrap();
    assert_eq!(
        c.registry("docker.io").unwrap().origin,
        "https://registry-1.docker.io"
    );
    assert_eq!(c.registry("quay.io").unwrap().origin, "https://quay.io");
    assert_eq!(
        c.registry("ghcr.io").unwrap().origin,
        "http://10.0.0.1:5000"
    );
}

#[tokio::test]
async fn g4_docker_hub_single_component_names_get_library() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&regs(&fake, &["docker.io", "ghcr.io"])).await;
    get(&sf.u("/v2/alpine/manifests/latest"), None).await;
    get(&sf.u("/v2/alpine/manifests/latest?ns=ghcr.io"), None).await;
    let paths: Vec<String> = fake.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        [
            "/v2/library/alpine/manifests/latest",
            "/v2/alpine/manifests/latest"
        ]
    );
}

#[tokio::test]
async fn g5_ns_is_not_sent_upstream() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&regs(&fake, &["docker.io"])).await;
    get(
        &sf.u("/v2/library/a/manifests/latest?ns=docker.io&foo=bar"),
        None,
    )
    .await;
    assert_eq!(fake.requests()[0].query, "");
}

#[tokio::test]
async fn u1_same_method_new_request_without_body() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&regs(&fake, &["docker.io"])).await;
    let d = fake.add_blob(&bytes(1000, 3), Mode::Plain);
    let r = client()
        .head(blob_url(&sf, "library/a", &d, "docker.io"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(hv(r.headers(), "content-length"), "1000");
    let rec = &fake.requests()[0];
    assert_eq!(rec.method, "HEAD");
    assert!(rec.header("content-length").is_none());
}

#[tokio::test]
async fn u2_only_accept_range_and_user_agent_go_upstream() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&format!("{}cache: false\n", regs(&fake, &["docker.io"]))).await;
    let d = fake.add_blob(&bytes(1000, 3), Mode::Plain);
    let r = client()
        .get(blob_url(&sf, "library/a", &d, "docker.io"))
        .header("accept", "application/x-test")
        .header("range", "bytes=0-9")
        .header("user-agent", "containerd/2.0")
        .header("x-custom", "1")
        .header("accept-language", "de")
        .header("cookie", "a=b")
        .header("authorization", "Bearer client-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    let rec = &fake.requests()[0];
    assert_eq!(rec.header("accept"), Some("application/x-test"));
    assert_eq!(rec.header("range"), Some("bytes=0-9"));
    assert_eq!(rec.header("user-agent"), Some("containerd/2.0"));
    for h in ["x-custom", "accept-language", "cookie", "authorization"] {
        assert!(rec.header(h).is_none(), "{h} must not go upstream");
    }
    fake.clear();
    get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!(
        fake.requests()[0].header("user-agent"),
        Some(&*format!("sailfish/{}", sailfish::VERSION))
    );
}

#[tokio::test]
async fn u6_responses_pass_through_minus_auth_and_cookies() {
    let fake = Fake::start(Scheme::None, &[]).await;
    let sf = start(&format!("{}cache: false\n", regs(&fake, &["docker.io"]))).await;
    let d = fake.add_blob(&bytes(1000, 3), Mode::Plain);
    let (s, h, _) = get(&blob_url(&sf, "library/a", &d, "docker.io"), None).await;
    assert_eq!(s, 200);
    assert_eq!(hv(&h, "x-upstream"), "yes");
    assert!(h.get("set-cookie").is_none());
    assert!(h.get("access-control-allow-origin").is_none());

    // An upstream 401 that survives U3 reaches the client without the upstream challenge.
    let basic = Fake::start(Scheme::Basic, &[("up", "uppass")]).await;
    let sf = start(&regs(&basic, &["docker.io"])).await;
    let (s, h, _) = get(&sf.u("/v2/library/a/manifests/latest"), None).await;
    assert_eq!(s, 401);
    assert!(h.get("www-authenticate").is_none());
}

#[tokio::test]
async fn u7_unreachable_upstream_is_502() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let sf = start(&format!(
        "registries:\n  docker.io: {{endpoint: \"http://127.0.0.1:{port}\"}}\n"
    ))
    .await;
    let (s, _, b) = get(&sf.u("/v2/library/a/manifests/latest"), None).await;
    assert_eq!(s, 502);
    assert_eq!(json(&b)["errors"][0]["message"], "upstream unavailable");
    assert!(
        sf.lines()
            .iter()
            .any(|l| l.starts_with("[Upstream] docker.io:"))
    );
}
