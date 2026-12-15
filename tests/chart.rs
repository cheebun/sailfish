//! Helm chart (SPEC H1–H4), rendered with `helm template`. Skipped when helm
//! is not installed; CI installs it. The kind install runs in ci.yml.

use std::path::Path;
use std::process::Command;

fn helm_available() -> bool {
    Command::new("helm")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// `helm template` with `--set` pairs: Ok(manifests) or Err(error text).
fn render(sets: &[&str]) -> Option<Result<String, String>> {
    if !helm_available() {
        eprintln!("skipped: helm not installed");
        return None;
    }
    let chart = Path::new(env!("CARGO_MANIFEST_DIR")).join("charts/sailfish");
    let mut cmd = Command::new("helm");
    cmd.args(["template", "t"]).arg(&chart);
    for s in sets {
        cmd.args(["--set", s]);
    }
    let out = cmd.output().expect("helm runs");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    Some(if out.status.success() {
        Ok(text)
    } else {
        Err(err)
    })
}

fn ok(sets: &[&str]) -> Option<String> {
    render(sets).map(|r| r.unwrap_or_else(|e| panic!("render failed with {sets:?}: {e}")))
}

/// The manifest of one kind (first match), for focused assertions.
fn doc<'a>(all: &'a str, kind: &str, name_part: &str) -> &'a str {
    all.split("\n---")
        .find(|d| d.contains(&format!("kind: {kind}\n")) && d.contains(name_part))
        .unwrap_or_else(|| panic!("no {kind} {name_part} in:\n{all}"))
}

const S3: &[&str] = &[
    "cache.storage.type=s3",
    "cache.storage.s3.existingSecret=s3-creds",
    "cache.storage.s3.bucket=b",
    "cache.storage.s3.region=r",
    "cache.storage.s3.endpoint=http://rustfs:9000",
];
const PG: &[&str] = &[
    "cache.database.type=postgres",
    "cache.database.postgres.existingSecret=pg-app",
];

fn with(base: &[&[&'static str]], extra: &[&'static str]) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = base.iter().flat_map(|b| b.iter().copied()).collect();
    v.extend_from_slice(extra);
    v
}

#[test]
fn h1_impossible_configurations_refuse_to_render() {
    let Some(_) = render(&[]) else { return };
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["replicaCount=2"],
            "replicaCount > 1 needs cache.storage.type=s3",
        ),
        (with(&[S3], &["replicaCount=2"]), "replicaCount > 1"),
        (with(&[PG], &["replicaCount=2"]), "replicaCount > 1"),
        (
            vec!["config.users[0].username=n", "existingConfigSecret=mine"],
            "either config or existingConfigSecret",
        ),
        (
            vec![
                "cache.storage.type=s3",
                "cache.storage.s3.bucket=b",
                "cache.storage.s3.region=r",
            ],
            "s3.existingSecret is required",
        ),
        (
            vec![
                "cache.storage.type=s3",
                "cache.storage.s3.existingSecret=s",
                "cache.storage.s3.region=r",
            ],
            "s3.bucket is required",
        ),
        (
            vec![
                "cache.storage.type=s3",
                "cache.storage.s3.existingSecret=s",
                "cache.storage.s3.bucket=b",
            ],
            "s3.region is required",
        ),
        (
            vec!["cache.database.type=postgres"],
            "postgres.existingSecret is required",
        ),
        (
            vec!["cache.storage.type=nfs"],
            "cache.storage.type must be local or s3",
        ),
        (vec!["config.listen=x"], "config.listen is set by the chart"),
        (
            vec!["config.token_secret=x"],
            "config.token_secret is set by the chart",
        ),
    ];
    for (sets, want) in cases {
        let e = render(&sets)
            .unwrap()
            .expect_err(&format!("{sets:?} rendered"));
        assert!(e.contains(want), "{sets:?}: {e}");
    }
    // What does render: two replicas on S3 + PostgreSQL, or without a cache.
    ok(&with(&[S3, PG], &["replicaCount=2"])).unwrap();
    ok(&["replicaCount=3", "cache.enabled=false"]).unwrap();
}

#[test]
fn h1_resources_per_mode() {
    let Some(all) = ok(&[]) else { return };
    let dep = doc(&all, "Deployment", "t-sailfish");
    assert!(dep.contains("type: Recreate"), "PVCs ⇒ Recreate");
    assert!(
        dep.contains("claimName: t-sailfish-blobs") && dep.contains("claimName: t-sailfish-sqlite")
    );
    assert!(
        dep.contains("value: /etc/sailfish/chart/sailfish.yaml"),
        "no user config ⇒ chart file only"
    );
    assert!(dep.contains("readOnlyRootFilesystem: true") && dep.contains("runAsUser: 65532"));
    assert!(dep.contains("path: /healthz") && dep.contains("path: /readyz"));
    assert!(dep.contains("topologyKey: kubernetes.io/hostname"));
    // release-please keeps Chart.yaml appVersion and Cargo.toml in step.
    let image = format!(
        "image: ghcr.io/cheebun/sailfish:{}",
        env!("CARGO_PKG_VERSION")
    );
    assert!(dep.contains(&image), "{image}");
    assert!(!all.contains("kind: PodDisruptionBudget"));
    let cm = doc(&all, "ConfigMap", "t-sailfish-chart");
    assert!(
        cm.contains("dir: /var/lib/sailfish/blobs")
            && cm.contains("path: /var/lib/sailfish/db/cache.db")
    );

    let all = ok(&with(&[S3, PG], &["replicaCount=2"])).unwrap();
    let dep = doc(&all, "Deployment", "t-sailfish");
    assert!(dep.contains("type: RollingUpdate"));
    assert!(!all.contains("kind: PersistentVolumeClaim"));
    assert!(all.contains("kind: PodDisruptionBudget") && all.contains("minAvailable: 1"));
    assert!(dep.contains("sizeLimit: 10Gi"), "staging emptyDir");
    let cm = doc(&all, "ConfigMap", "t-sailfish-chart");
    for want in [
        "endpoint: \"http://rustfs:9000\"",
        "force_path_style: true",
        "access_key_file: /etc/sailfish/s3/access-key",
        "url_file: /etc/sailfish/postgres/uri",
    ] {
        assert!(cm.contains(want), "{want} in {cm}");
    }

    let all = ok(&[
        "cache.enabled=false",
        "config.users[0].username=n",
        "config.users[0].password=12345678",
    ])
    .unwrap();
    assert!(doc(&all, "ConfigMap", "t-sailfish-chart").contains("cache: false"));
    let dep = doc(&all, "Deployment", "t-sailfish");
    assert!(
        dep.contains("value: /etc/sailfish/user/sailfish.yaml:/etc/sailfish/chart/sailfish.yaml")
    );
    assert!(dep.contains("secretName: t-sailfish-config"));

    let digest = format!("sha256:{}", "0".repeat(64));
    let all = ok(&[&format!("image.digest={digest}")]).unwrap();
    assert!(all.contains(&format!("image: ghcr.io/cheebun/sailfish@{digest}")));
    let all = ok(&["existingConfigSecret=mine"]).unwrap();
    assert!(doc(&all, "Deployment", "t-sailfish").contains("secretName: mine"));
    assert!(!all.contains("t-sailfish-config"));
    assert!(
        ok(&["ingress.enabled=true"])
            .unwrap()
            .contains("kind: Ingress")
    );
    assert!(
        ok(&["httpRoute.enabled=true", "httpRoute.parentRefs[0].name=gw"])
            .unwrap()
            .contains("kind: HTTPRoute")
    );
    // A token Secret of our own, kept on uninstall; or the user's.
    let all = ok(&[]).unwrap();
    let tok = doc(&all, "Secret", "t-sailfish-token");
    assert!(tok.contains("helm.sh/resource-policy: keep"));
    let all = ok(&["tokenSecret.existingSecret=shared"]).unwrap();
    assert!(
        !all.contains("t-sailfish-token\n")
            && doc(&all, "Deployment", "t-sailfish").contains("secretName: shared")
    );
}

#[test]
fn h2_credentials_only_in_secrets() {
    let Some(all) = ok(&with(
        &[S3, PG],
        &[
            "config.users[0].username=node",
            "config.users[0].password=user-pass-secret",
        ],
    )) else {
        return;
    };
    let cm = doc(&all, "ConfigMap", "t-sailfish-chart");
    assert!(!cm.contains("user-pass-secret"));
    for d in all.split("\n---").filter(|d| !d.contains("kind: Secret\n")) {
        assert!(
            !d.contains("user-pass-secret"),
            "password outside a Secret:\n{d}"
        );
    }
    let dep = doc(&all, "Deployment", "t-sailfish");
    // The only environment variable is the config path; credentials are files.
    assert!(
        !dep.contains("secretKeyRef"),
        "credentials are mounted as files, never env"
    );
    assert!(dep.contains("secretName: s3-creds") && dep.contains("secretName: pg-app"));
}

#[test]
fn h3_no_object_store_or_database_is_deployed() {
    let Some(all) = ok(&with(
        &[S3, PG],
        &["replicaCount=2", "ingress.enabled=true"],
    )) else {
        return;
    };
    let kinds: Vec<&str> = all
        .lines()
        .filter_map(|l| l.strip_prefix("kind: "))
        .collect();
    for k in &kinds {
        assert!(
            [
                "Secret",
                "ConfigMap",
                "Service",
                "Deployment",
                "PodDisruptionBudget",
                "Ingress",
                "PersistentVolumeClaim"
            ]
            .contains(k),
            "unexpected kind {k}"
        );
    }
    assert_eq!(kinds.iter().filter(|k| **k == "Deployment").count(), 1);
    assert!(!all.contains("image: postgres") && !all.to_lowercase().contains("image: rustfs"));
}

#[test]
fn h4_notes_show_the_registries_snippet_and_cache_commands() {
    if !helm_available() {
        eprintln!("skipped: helm not installed");
        return;
    }
    let chart = Path::new(env!("CARGO_MANIFEST_DIR")).join("charts/sailfish");
    let out = Command::new("helm")
        .args(["install", "t"])
        .arg(&chart)
        .arg("--dry-run=client")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let notes = String::from_utf8_lossy(&out.stdout);
    let notes = &notes[notes.find("NOTES:").expect("NOTES")..];
    assert!(notes.contains("/etc/rancher/k3s/registries.yaml"));
    assert!(notes.contains("endpoint: [\"https://<sailfish host>\"]"));
    assert!(notes.contains("exec -it deploy/t-sailfish -- sailfish cache remove <image>"));
}
