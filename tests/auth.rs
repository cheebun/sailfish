//! Client authorization (A1–A9, O6).

mod support;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use support::*;

async fn setup() -> (Fake, Sf) {
    let fake = Fake::start(Scheme::Bearer, &[]).await;
    let sf = start(&format!("{}{USERS}", regs(&fake, &["docker.io"]))).await;
    (fake, sf)
}

fn basic(u: &str, p: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{u}:{p}")))
}

#[tokio::test]
async fn a1_basic_get_form() {
    let (_f, sf) = setup().await;
    let ok = client()
        .get(sf.u("/auth/token"))
        .header("authorization", basic("node", "node-password"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    for h in [
        "Basic !!!notbase64",
        &format!("Basic {}", STANDARD.encode("nocolon")),
        &basic("", "node-password"),
    ] {
        let r = client()
            .get(sf.u("/auth/token"))
            .header("authorization", h)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "{h}");
    }
}

#[tokio::test]
async fn a2_post_password_form() {
    let (_f, sf) = setup().await;
    let post = |body: String, ct: &'static str| {
        let u = sf.u("/auth/token");
        async move {
            client()
                .post(u)
                .header("content-type", ct)
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let form = "application/x-www-form-urlencoded";
    assert_eq!(
        post(
            "grant_type=password&username=node&password=node-password&service=sailfish".into(),
            form
        )
        .await,
        200
    );
    assert_eq!(
        post("grant_type=refresh_token&refresh_token=x".into(), form).await,
        401
    );
    assert_eq!(
        post(
            "grant_type=password&username=node&password=wrong-password".into(),
            form
        )
        .await,
        401
    );
    assert_eq!(
        post(
            "grant_type=password&username=node&password=node-password".into(),
            "text/plain"
        )
        .await,
        401
    );
    let big = format!(
        "grant_type=password&username=node&password=node-password&pad={}",
        "x".repeat(9000)
    );
    assert_eq!(post(big, form).await, 401);
}

#[tokio::test]
async fn a3_token_response_shape() {
    let (_f, sf) = setup().await;
    let (s, h, b) = {
        let r = client()
            .get(sf.u("/auth/token"))
            .header("authorization", basic("node", "node-password"))
            .send()
            .await
            .unwrap();
        (
            r.status().as_u16(),
            r.headers().clone(),
            r.bytes().await.unwrap(),
        )
    };
    assert_eq!(s, 200);
    assert_eq!(hv(&h, "content-type"), "application/json");
    let v = json(&b);
    assert_eq!(v["token"], v["access_token"]);
    assert_eq!(v["expires_in"], 900);
    assert!(v["issued_at"].as_str().unwrap().ends_with('Z'));

    let r = client()
        .get(sf.u("/auth/token"))
        .header("authorization", basic("node", "bad-password"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(
        hv(r.headers(), "www-authenticate"),
        "Basic realm=\"sailfish\""
    );
    assert_eq!(
        json(&r.bytes().await.unwrap())["errors"][0]["code"],
        "UNAUTHORIZED"
    );

    // No users: every token request fails.
    let open = start("").await;
    let r = client()
        .get(open.u("/auth/token"))
        .header("authorization", basic("node", "node-password"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test]
async fn a4_token_ttl_is_configurable() {
    let sf = start(&format!("{USERS}token_ttl: 2h\n")).await;
    let r = client()
        .get(sf.u("/auth/token"))
        .header("authorization", basic("node", "node-password"))
        .send()
        .await
        .unwrap();
    assert_eq!(json(&r.bytes().await.unwrap())["expires_in"], 7200);
    let t = token(&sf, "node", "node-password").await;
    assert!(t.starts_with("v1."));
    assert_eq!(t.split('.').count(), 3);
}

#[tokio::test]
async fn a5_gate_challenges_unauthenticated_requests() {
    let (fake, sf) = setup().await;
    fake.add_image("library/alpine", "latest");
    let (s, h, b) = get(&sf.u("/v2/library/alpine/manifests/latest"), None).await;
    assert_eq!(s, 401);
    let port = sf.port;
    assert_eq!(
        hv(&h, "www-authenticate"),
        format!(
            "Bearer realm=\"http://127.0.0.1:{port}/auth/token\",service=\"sailfish\",scope=\"repository:library/alpine:pull\""
        )
    );
    assert_eq!(json(&b)["errors"][0]["code"], "UNAUTHORIZED");
    let (s, h, _) = get(&sf.u("/v2/"), None).await;
    assert_eq!(s, 401);
    assert!(!hv(&h, "www-authenticate").contains("scope="));
    assert_eq!(get(&sf.u("/v2/"), Some("v1.forged.token")).await.0, 401);

    let t = token(&sf, "node", "node-password").await;
    assert_eq!(get(&sf.u("/v2/"), Some(&t)).await.0, 200);
    assert_eq!(
        get(&sf.u("/v2/library/alpine/manifests/latest"), Some(&t))
            .await
            .0,
        200
    );
    assert!(sf.access_for("/manifests/latest").contains("user=node"));
}

#[tokio::test]
async fn a6_unknown_user_and_wrong_password_both_fail() {
    let (_f, sf) = setup().await;
    for (u, p) in [
        ("ghost", "node-password"),
        ("node", "node-passwordx"),
        ("node", ""),
    ] {
        let r = client()
            .get(sf.u("/auth/token"))
            .header("authorization", basic(u, p))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "{u}");
    }
}

#[tokio::test]
async fn a7_shared_secret_tokens_work_across_instances() {
    let secret = "s".repeat(40);
    let a = start(&format!("{USERS}token_secret: \"{secret}\"\n")).await;
    let b = start(&format!("{USERS}token_secret: \"{secret}\"\n")).await;
    let c = start(USERS).await;
    let t = token(&a, "node", "node-password").await;
    assert_eq!(get(&b.u("/v2/"), Some(&t)).await.0, 200);
    assert_eq!(
        get(&c.u("/v2/"), Some(&t)).await.0,
        401,
        "a random secret differs"
    );
    // The random secret survives a reload (K13).
    let t = token(&c, "node", "node-password").await;
    let cfg = sailfish::config::from_value(&sailfish::config::parse_yaml(USERS).unwrap(), vec![])
        .unwrap();
    c.app.apply(cfg);
    assert_eq!(get(&c.u("/v2/"), Some(&t)).await.0, 200);
}

#[tokio::test]
async fn a8_public_origin_from_headers_or_config() {
    let (_f, sf) = setup().await;
    let r = client()
        .get(sf.u("/v2/"))
        .header("x-forwarded-proto", "https, http")
        .header("x-forwarded-host", "hub.example.com")
        .send()
        .await
        .unwrap();
    assert!(
        hv(r.headers(), "www-authenticate")
            .starts_with("Bearer realm=\"https://hub.example.com/auth/token\"")
    );
    let r = client()
        .get(sf.u("/v2/"))
        .header("host", "mirror.test:8080")
        .send()
        .await
        .unwrap();
    assert!(
        hv(r.headers(), "www-authenticate")
            .starts_with("Bearer realm=\"http://mirror.test:8080/auth/token\"")
    );

    let pinned = start(&format!(
        "{USERS}public_origin: https://pinned.example.com/\n"
    ))
    .await;
    let r = client()
        .get(pinned.u("/v2/"))
        .header("x-forwarded-host", "evil.test")
        .send()
        .await
        .unwrap();
    assert!(
        hv(r.headers(), "www-authenticate")
            .starts_with("Bearer realm=\"https://pinned.example.com/auth/token\"")
    );
}

#[tokio::test]
async fn a9_client_credentials_never_reach_the_upstream() {
    let fake = Fake::start(Scheme::Bearer, &[("up", "uppass")]).await;
    let yaml = format!(
        "{USERS}registries:\n  docker.io:\n    endpoint: \"{}\"\n    auth: {{username: up, password: uppass}}\n  ghcr.io: {{endpoint: \"{}\"}}\n",
        fake.url, fake.url
    );
    let sf = start(&yaml).await;
    let img = fake.add_image("library/alpine", "latest");
    let t = token(&sf, "node", "node-password").await;
    for ns in ["docker.io", "ghcr.io"] {
        let base = if ns == "docker.io" {
            "library/alpine"
        } else {
            "x/y"
        };
        get(
            &sf.u(&format!("/v2/{base}/manifests/latest?ns={ns}")),
            Some(&t),
        )
        .await;
        get(&blob_url(&sf, base, &img.layers[0], ns), Some(&t)).await;
        get(&sf.u(&format!("/v2/{base}/tags/list?ns={ns}")), Some(&t)).await;
    }
    drain(&sf).await;
    let client_basic = basic("node", "node-password");
    let reqs = fake.requests();
    assert!(!reqs.is_empty());
    for r in reqs {
        let a = r.header("authorization").unwrap_or("");
        assert!(!a.contains(&t), "sailfish token leaked to {}", r.path);
        assert_ne!(a, client_basic, "client Basic leaked to {}", r.path);
        assert!(
            !a.contains("node"),
            "client credential leaked to {}",
            r.path
        );
    }
}

#[tokio::test]
async fn o6_auth_events_are_logged_without_secrets() {
    let (_f, sf) = setup().await;
    token(&sf, "node", "node-password").await;
    let _ = client()
        .get(sf.u("/auth/token"))
        .header("authorization", basic("node", "wrong-pass"))
        .send()
        .await;
    let lines = sf.lines().join("\n");
    assert!(lines.contains("[Auth] token issued sub=node ip=127.0.0.1"));
    assert!(lines.contains("[Auth] token request rejected ip=127.0.0.1"));
    assert!(
        !lines.contains("node-password") && !lines.contains("wrong-pass") && !lines.contains("v1.")
    );
}
