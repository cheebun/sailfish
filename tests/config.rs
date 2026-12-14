//! Configuration (K1–K13).

mod support;

use std::io::Write;

use sailfish::config::{self, check_legacy_env, from_value, load, parse_yaml};
use serde_json::{Value, json};
use support::*;

fn err(v: Value) -> String {
    from_value(&v, vec![]).unwrap_err().0
}

fn yaml(s: &str) -> Value {
    parse_yaml(s).unwrap()
}

#[test]
fn k1_files_merge_by_top_level_key_and_defaults_apply() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.yaml");
    let b = dir.path().join("b.json");
    std::fs::write(
        &a,
        "listen: \"127.0.0.1:1\"\nlog_level: debug\nregistries: {quay.io: {}}\n",
    )
    .unwrap();
    std::fs::write(
        &b,
        r#"{"listen": "127.0.0.1:2", "registries": {"ghcr.io": {}}}"#,
    )
    .unwrap();
    let paths = vec![a.display().to_string(), b.display().to_string()];
    let c = load(&paths).unwrap();
    assert_eq!(c.listen.to_string(), "127.0.0.1:2");
    assert_eq!(c.log_level.as_str(), "debug");
    assert_eq!(c.registries.len(), 1);
    assert!(
        c.registry("ghcr.io").is_some(),
        "later files replace whole top-level keys"
    );

    let d = load(&[]).unwrap();
    assert_eq!(d.sources, ["built-in defaults"]);
    assert!(!d.auth_enabled());
    assert_eq!(d.registries.len(), 25);
    assert_eq!(d.listen.to_string(), "[::]:8080");
    assert!(d.cache.is_some());

    assert!(
        load(&["/nonexistent/sailfish.yaml".into()])
            .unwrap_err()
            .0
            .contains("cannot read")
    );
    let txt = dir.path().join("c.txt");
    std::fs::write(&txt, "{}").unwrap();
    assert!(
        load(&[txt.display().to_string()])
            .unwrap_err()
            .0
            .contains("unsupported extension")
    );

    assert_eq!(
        config::config_paths(&[], Some("a.yaml:b.yaml")),
        ["a.yaml", "b.yaml"]
    );
    assert_eq!(
        config::config_paths(&["x.yaml".into()], Some("a.yaml")),
        ["x.yaml"]
    );
}

#[test]
fn k2_unknown_keys_and_errors_name_the_key() {
    assert!(err(json!({"auth": {"mode": "enforce"}})).starts_with("config: auth: unknown key"));
    assert!(
        err(json!({"cache": {"storage": {"local": {"path": "/x"}}}}))
            .contains("cache.storage.local.path: unknown key")
    );
    assert!(
        err(json!({"registries": {"docker.io": {"mirror": 1}}}))
            .contains("registries.\"docker.io\".mirror")
    );
    assert!(err(json!({"log_level": "loud"})).contains("log_level: must be one of"));
    assert!(err(json!([1])).contains("top level must be a mapping"));
}

#[test]
fn k3_secret_files() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    writeln!(f, "file-password").unwrap();
    let p = f.path().display().to_string();
    let c = from_value(
        &json!({"users": [{"username": "n", "password_file": p}]}),
        vec![],
    )
    .unwrap();
    assert_eq!(
        c.password("n"),
        Some("file-password"),
        "one trailing newline removed"
    );
    let both = json!({"users": [{"username": "n", "password": "abcdefgh", "password_file": p}]});
    assert!(
        err(both).contains("users[0].password: set either password or password_file, not both")
    );
    assert!(
        err(json!({"token_secret_file": "/nonexistent"}))
            .contains("token_secret_file: cannot read")
    );
}

#[test]
fn k4_users() {
    assert!(
        err(json!({"users": [{"username": "n", "password": "1234567"}]}))
            .contains("users[0].password: must be at least 8 characters")
    );
    assert!(
        from_value(
            &json!({"users": [{"username": "n", "password": "12345678"}]}),
            vec![]
        )
        .unwrap()
        .auth_enabled()
    );
    let u = json!({"username": "n", "password": "12345678"});
    assert!(err(json!({"users": [u, u]})).contains("duplicate user"));
    assert!(
        err(json!({"users": [{"username": "a:b", "password": "12345678"}]}))
            .contains("users[0].username")
    );
    assert!(
        err(json!({"users": [{"username": "", "password": "12345678"}]}))
            .contains("users[0].username")
    );
}

#[test]
fn k5_token_secret_and_ttl() {
    assert!(
        err(json!({"token_secret": "short"}))
            .contains("token_secret: must be at least 32 characters")
    );
    let c = from_value(&json!({"token_ttl": "1d"}), vec![]).unwrap();
    assert_eq!(c.token_ttl_secs, 86_400);
    assert!(err(json!({"token_ttl": "30s"})).contains("token_ttl"));
    assert!(err(json!({"token_ttl": "25h"})).contains("between 1m and 24h"));
    assert!(err(json!({"token_ttl": "0m"})).contains("between 1m and 24h"));
}

#[test]
fn k6_upstream_auth_requires_users() {
    let r = json!({"docker.io": {"auth": {"username": "u", "password": "p"}}});
    assert!(
        err(json!({"registries": r}))
            .contains("registries.\"docker.io\".auth: upstream credentials require users")
    );
    assert!(
        from_value(
            &json!({"registries": r, "users": [{"username": "n", "password": "12345678"}]}),
            vec![]
        )
        .is_ok()
    );
}

#[test]
fn k7_registry_keys_and_endpoints() {
    assert!(err(json!({"registries": {"Docker.io": {}}})).contains("lower-case host[:port]"));
    assert!(
        err(json!({"registries": {"docker.io": {}, "index.docker.io": {}}}))
            .contains("same registry")
    );
    assert!(from_value(&json!({"registries": {"localhost:5000": {}}}), vec![]).is_ok());
    for bad in ["ftp://x", "https://x/path", "not a url", "https://u:p@x"] {
        assert!(
            err(json!({"registries": {"x.io": {"endpoint": bad}}})).contains("endpoint"),
            "{bad}"
        );
    }
}

#[test]
fn k8_cache_limits() {
    let c = from_value(
        &json!({"cache": {"max_size": "500MB", "max_age": "12h"}}),
        vec![],
    )
    .unwrap();
    let s = c.cache.unwrap();
    assert_eq!((s.max_size, s.max_age_ms), (500_000_000, 43_200_000));
    assert_eq!(
        from_value(
            &json!({"cache": {"max_size": "1KiB", "max_age": 0}}),
            vec![]
        )
        .unwrap()
        .cache
        .unwrap()
        .max_size,
        1024
    );
    assert!(err(json!({"cache": {"max_size": "10G"}})).contains("cache.max_size"));
    assert!(err(json!({"cache": {"max_size": "0B"}})).contains("greater than zero"));
    assert!(err(json!({"cache": {"max_age": "7w"}})).contains("cache.max_age"));
    assert!(err(json!({"cache": {"storage": {"local": {}, "s3": {}}}})).contains("exactly one"));
    assert!(err(json!({"cache": {"zero_copy": "yes"}})).contains("cache.zero_copy"));
}

#[test]
fn k9_listen_and_proxies() {
    assert_eq!(
        from_value(&json!({"listen": "[::1]:9000"}), vec![])
            .unwrap()
            .listen
            .host,
        "::1"
    );
    for bad in ["8080", "[::1]", "host:", "host:99999", "a:b:c"] {
        assert!(
            err(json!({"listen": bad})).starts_with("config: listen"),
            "{bad}"
        );
    }
    assert!(err(json!({"trusted_proxies": ["10.0.0.0/33"]})).contains("trusted_proxies[0]"));
    assert!(err(json!({"trusted_proxies": "10.0.0.0/8"})).contains("trusted_proxies"));
}

#[test]
fn k10_legacy_environment_is_refused() {
    let e = check_legacy_env(|k| (k == "AUTH_MODE").then(|| "enforce".to_string())).unwrap_err();
    assert!(e.0.starts_with("AUTH_MODE is no longer read"));
    let w = check_legacy_env(|k| (k == "PORT").then(|| "1".to_string())).unwrap();
    assert_eq!(w.len(), 1);
    assert!(check_legacy_env(|_| None).unwrap().is_empty());
}

#[test]
fn k11_cache_defaults_and_off() {
    let c = from_value(&json!({}), vec![]).unwrap().cache.unwrap();
    assert_eq!(
        c.local_dir().unwrap().display().to_string(),
        "/var/lib/sailfish/blobs"
    );
    assert_eq!(c.database.describe(), "sqlite /var/lib/sailfish/cache.db");
    assert_eq!(
        (
            c.max_size_text.as_str(),
            c.max_age_text.as_str(),
            c.zero_copy
        ),
        ("10GiB", "7d", true)
    );
    assert!(
        from_value(&yaml("cache: false"), vec![])
            .unwrap()
            .cache
            .is_none()
    );
    assert!(
        from_value(&yaml("cache: true"), vec![])
            .unwrap()
            .cache
            .is_some()
    );
}

#[tokio::test]
async fn k11_unwritable_cache_dir_names_the_keys() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "x").unwrap();
    let cfg = config_in(
        &format!(
            "cache: {{storage: {{local: {{dir: \"{}/sub\"}}}}, database: {{sqlite: {{path: \"{{dir}}/c.db\"}}}}}}\n",
            file.display()
        ),
        dir.path(),
    );
    let log = std::sync::Arc::new(sailfish::log::Logger::capturing(sailfish::log::Level::Info));
    let opts = sailfish::app::AppOptions {
        log,
        maintenance: true,
        zero_copy_everywhere: false,
    };
    let e = sailfish::app::App::new(cfg, opts).await.err().unwrap();
    assert!(
        e.contains("cache.storage.local.dir") && e.contains("cache: false"),
        "{e}"
    );
}

#[tokio::test]
async fn k13_reload_applies_or_rejects_as_a_whole() {
    let sf = start(USERS).await;
    let t = token(&sf, "node", "node-password").await;
    let next = from_value(
        &yaml("users: [{username: other, password: \"other-pass\"}]\ntoken_ttl: 1h\nlisten: \"127.0.0.1:1\"\ncache: {max_size: 1GiB, storage: {local: {dir: /elsewhere}}}\n"),
        vec![],
    )
    .unwrap();
    let notes = sf.app.apply(next);
    assert!(notes.iter().any(|n| n.contains("listen changed")));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("different cache directory"))
    );
    assert_eq!(
        get(&sf.u("/v2/"), Some(&t)).await.0,
        200,
        "random secret kept across reload"
    );
    let r = client()
        .get(sf.u("/auth/token"))
        .basic_auth("node", Some("node-password"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "removed user");
    let r = client()
        .get(sf.u("/auth/token"))
        .basic_auth("other", Some("other-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(json(&r.bytes().await.unwrap())["expires_in"], 3600);
}

#[test]
fn k8_s3_and_postgres_settings() {
    use sailfish::config::{DatabaseSettings, StorageSettings};
    let mut key = tempfile::NamedTempFile::new().unwrap();
    writeln!(key, "secret-from-file").unwrap();
    let v = json!({"cache": {
        "storage": {"s3": {"endpoint": "http://127.0.0.1:9000", "region": "us-east-1", "bucket": "b",
                           "prefix": "/blobs/", "force_path_style": true, "access_key": "ak",
                           "secret_key_file": key.path().display().to_string()}},
        "database": {"postgres": {"url": "postgres://u:pw-secret@db:5432/sailfish"}}}});
    let c = from_value(&v, vec![]).unwrap().cache.unwrap();
    let StorageSettings::S3(s3) = &c.storage else {
        panic!("s3")
    };
    assert_eq!((s3.prefix.as_str(), s3.force_path_style), ("blobs", true));
    assert_eq!(s3.credentials.as_ref().unwrap().1, "secret-from-file");
    assert_eq!(
        s3.staging_dir.display().to_string(),
        "/var/lib/sailfish/staging"
    );
    assert!(matches!(c.database, DatabaseSettings::Postgres { .. }));
    let shown = format!("{} {:?}", c.describe(), c);
    assert!(
        shown.contains("s3 http://127.0.0.1:9000 b/blobs")
            && shown.contains("postgres db:5432/sailfish"),
        "{shown}"
    );
    assert!(
        !shown.contains("pw-secret") && !shown.contains("secret-from-file"),
        "{shown}"
    );

    let s3 = |extra: Value| {
        let mut base = json!({"region": "r", "bucket": "b"});
        base.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"cache": {"storage": {"s3": base}}})
    };
    assert!(
        err(json!({"cache": {"storage": {"s3": {"bucket": "b"}}}}))
            .contains("cache.storage.s3.region: is required")
    );
    assert!(
        err(json!({"cache": {"storage": {"s3": {"region": "r"}}}}))
            .contains("cache.storage.s3.bucket")
    );
    assert!(err(s3(json!({"access_key": "a"}))).contains("set both access_key and secret_key"));
    assert!(err(s3(json!({"endpoint": "s3.example.com"}))).contains("cache.storage.s3.endpoint"));
    assert!(
        err(s3(
            json!({"secret_key": "x", "secret_key_file": "/x", "access_key": "a"})
        ))
        .contains("not both")
    );
    assert!(
        err(json!({"cache": {"database": {"postgres": {"url": "mysql://x"}}}}))
            .contains("cache.database.postgres.url")
    );
    assert!(err(json!({"cache": {"database": {"postgres": {}}}})).contains("is required"));
}

#[test]
fn k1_the_example_file_is_valid() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/sailfish.example.yaml");
    let c = load(&[p.to_string()]).unwrap();
    assert_eq!(c.users.len(), 2);
    assert!(c.registry("docker.io").unwrap().auth.is_some());
}
