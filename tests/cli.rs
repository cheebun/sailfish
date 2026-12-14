//! Cache commands (L1–L7).

mod support;

use sailfish::cache::cli::{self, CacheCommand};
use sailfish::cache::pull::{self, PullCommand};
use sailfish::config::Config;
use serde_json::json;
use support::*;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

struct Env {
    fake: Fake,
    cfg: Config,
    img: Image,
    python_layer: String,
    _dir: tempfile::TempDir,
}

/// debian: a two-platform image; python: one manifest sharing debian's
/// config blob, plus a layer of its own.
async fn env() -> Env {
    let fake = Fake::start(Scheme::None, &[]).await;
    let img = fake.add_image("library/debian", "latest");
    let layer = bytes(9000, 17);
    let python_layer = fake.add_blob(&layer, Mode::Plain);
    let doc = json!({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": img.config, "size": 300},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": python_layer, "size": layer.len()}]});
    fake.add_manifest("library/python", Some("3"), &doc, OCI_MANIFEST);
    let dir = tempfile::tempdir().unwrap();
    let cfg = config_in(&regs(&fake, &["docker.io", "ghcr.io"]), dir.path());
    Env {
        fake,
        cfg,
        img,
        python_layer,
        _dir: dir,
    }
}

async fn pull(e: &Env, image: &str, platforms: &[&str], all: bool) -> (i32, TestIo) {
    let mut io = TestIo::default();
    let cmd = PullCommand {
        image: image.into(),
        platforms: platforms.iter().map(|s| s.to_string()).collect(),
        all_platforms: all,
    };
    let code = pull::run(&cmd, &e.cfg, &mut io).await;
    (code, io)
}

async fn run(e: &Env, cmd: CacheCommand, io: &mut TestIo) -> i32 {
    cli::run(&cmd, &e.cfg, io).await
}

fn remove(image: &str, with_shared: bool, yes: bool, dry_run: bool) -> CacheCommand {
    CacheCommand::Remove {
        image: image.into(),
        with_shared,
        yes,
        dry_run,
    }
}

async fn digests(e: &Env) -> Vec<String> {
    let mut io = TestIo::default();
    let c = cli::open_for_cli(&e.cfg, &mut io).await.unwrap();
    let all =
        c.db.all()
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.digest)
            .collect();
    c.close().await;
    all
}

#[tokio::test]
async fn l1_image_names_follow_docker_rules() {
    let e = env().await;
    pull(&e, "debian", &["linux/amd64"], false).await;
    let mut io = TestIo::default();
    assert_eq!(
        run(
            &e,
            remove("docker.io/library/debian", false, true, true),
            &mut io
        )
        .await,
        0
    );
    assert!(io.text().contains("used only by docker.io/library/debian"));
    let mut io = TestIo::default();
    assert_eq!(
        run(
            &e,
            remove("index.docker.io/debian", false, true, true),
            &mut io
        )
        .await,
        0
    );
    assert!(io.text().contains("docker.io/library/debian"));
    let mut io = TestIo::default();
    assert_eq!(
        run(&e, remove("debian:12", false, true, false), &mut io).await,
        1
    );
    assert!(io.err[0].contains("tags are not accepted"));
}

#[tokio::test]
async fn l2_remove_keeps_shared_objects_unless_asked() {
    let e = env().await;
    pull(&e, "debian", &["linux/amd64"], false).await;
    pull(&e, "python:3", &[], false).await;
    let mut io = TestIo::default();
    assert_eq!(
        run(&e, remove("python", false, true, false), &mut io).await,
        0
    );
    let t = io.text();
    assert!(
        t.contains(
            "The following 2 objects are used only by docker.io/library/python and will be removed"
        ),
        "{t}"
    );
    assert!(
        t.contains("The following 1 objects are also used by other images and will be kept"),
        "{t}"
    );
    assert!(t.contains("docker.io/library/debian"));
    assert!(t.contains("(use --with-shared"));
    let left = digests(&e).await;
    assert!(left.contains(&e.img.config) && !left.contains(&e.python_layer));

    pull(&e, "python:3", &[], false).await;
    let mut io = TestIo::default();
    assert_eq!(
        run(&e, remove("python", true, true, false), &mut io).await,
        0
    );
    assert!(io.text().contains("will be removed too"));
    assert!(!digests(&e).await.contains(&e.img.config));
}

#[tokio::test]
async fn l3_clean_removes_everything() {
    let e = env().await;
    pull(&e, "debian", &[], true).await;
    let mut io = TestIo::default();
    assert_eq!(
        run(
            &e,
            CacheCommand::Clean {
                yes: true,
                dry_run: false
            },
            &mut io
        )
        .await,
        0
    );
    assert!(io.text().contains("Removed "));
    assert!(digests(&e).await.is_empty());
    let mut io = TestIo::default();
    assert_eq!(
        run(
            &e,
            CacheCommand::Clean {
                yes: true,
                dry_run: false
            },
            &mut io
        )
        .await,
        0
    );
    assert_eq!(io.out, ["Nothing to remove."]);
}

#[tokio::test]
async fn l4_confirmation_dry_run_and_terminals() {
    let e = env().await;
    pull(&e, "debian", &["linux/amd64"], false).await;
    let n = digests(&e).await.len();
    let clean = |yes, dry_run| CacheCommand::Clean { yes, dry_run };

    let mut io = TestIo::default();
    assert_eq!(run(&e, clean(false, true), &mut io).await, 0);
    assert!(
        io.text()
            .contains(&format!("The following {n} objects will be removed"))
    );

    let mut io = TestIo::default();
    assert_eq!(run(&e, clean(false, false), &mut io).await, 1);
    assert!(io.err[0].contains("pass -y"));

    let mut io = TestIo {
        interactive: true,
        answer: "n\n".into(),
        ..Default::default()
    };
    assert_eq!(run(&e, clean(false, false), &mut io).await, 1);
    assert!(io.out.contains(&"Continue? [y/N] ".to_string()));
    assert_eq!(io.out.last().unwrap(), "Aborted.");
    assert_eq!(digests(&e).await.len(), n);

    let mut io = TestIo {
        interactive: true,
        answer: "yes\n".into(),
        ..Default::default()
    };
    assert_eq!(run(&e, clean(false, false), &mut io).await, 0);
    assert!(digests(&e).await.is_empty());
}

#[tokio::test]
async fn l5_removal_deletes_rows_and_files() {
    let e = env().await;
    pull(&e, "python:3", &[], false).await;
    let mut io = TestIo::default();
    let c = cli::open_for_cli(&e.cfg, &mut io).await.unwrap();
    assert!(c.store.exists(&e.python_layer).await.unwrap());
    run(&e, remove("python", true, true, false), &mut io).await;
    assert!(!c.store.exists(&e.python_layer).await.unwrap());
    c.close().await;
    assert!(digests(&e).await.is_empty());
}

#[tokio::test]
async fn l6_list_and_stats() {
    let e = env().await;
    let mut io = TestIo::default();
    assert_eq!(run(&e, CacheCommand::List, &mut io).await, 0);
    assert_eq!(io.out, ["The cache is empty."]);
    let mut io = TestIo::default();
    assert_eq!(run(&e, CacheCommand::Stats, &mut io).await, 0);
    assert_eq!(io.out, ["The cache is empty."]);

    pull(&e, "debian", &["linux/amd64"], false).await;
    pull(&e, "python:3", &[], false).await;
    let mut io = TestIo::default();
    assert_eq!(run(&e, CacheCommand::List, &mut io).await, 0);
    assert!(io.out[0].starts_with("IMAGE") && io.out[0].contains("OBJECTS  MANIFESTS  SIZE"));
    assert!(
        io.out[1].starts_with("docker.io/library/debian"),
        "largest first: {:?}",
        io.out
    );
    assert!(io.out[2].starts_with("docker.io/library/python"));

    let mut io = TestIo::default();
    assert_eq!(run(&e, CacheCommand::Stats, &mut io).await, 0);
    let t = io.text();
    assert!(t.contains("Objects:    7 (4 blobs, 3 manifests)"), "{t}");
    assert!(t.contains("of 10GiB"));
    assert!(t.contains("Max age:    7d"));
}

#[tokio::test]
async fn l7_pull_fills_the_cache_like_containerd() {
    let e = env().await;
    let (code, io) = pull(&e, "debian", &["linux/amd64"], false).await;
    assert_eq!(code, 0, "{:?}", io.err);
    let t = io.text();
    assert!(t.starts_with("Pulling docker.io/library/debian:latest (linux/amd64) into the cache"));
    assert!(t.contains("index ") && t.contains("linux/amd64  downloaded"));
    assert!(t.contains("Done: 5 objects, 5 downloaded"), "{t}");
    let have = digests(&e).await;
    for d in [
        &e.img.index,
        &e.img.manifests[0],
        &e.img.config,
        &e.img.layers[0],
        &e.img.layers[1],
    ] {
        assert!(have.contains(d));
    }
    assert!(
        !have.contains(&e.img.layers[2]),
        "other platforms are skipped"
    );

    e.fake.clear();
    let (_, io) = pull(&e, "debian", &["linux/amd64"], false).await;
    assert!(io.text().contains("4 already cached"), "{}", io.text());
    assert_eq!(e.fake.count(None, "/blobs/"), 0);

    let (code, io) = pull(&e, "debian", &[], true).await;
    assert_eq!(code, 0);
    assert!(io.text().contains("linux/arm64"));
    assert!(digests(&e).await.contains(&e.img.layers[2]));

    let (code, io) = pull(&e, "debian", &["windows/amd64"], false).await;
    assert_eq!(code, 1);
    assert!(
        io.err[0].contains("available: linux/amd64, linux/arm64"),
        "{:?}",
        io.err
    );
    let (code, io) = pull(&e, "quay.io/a/b", &[], false).await;
    assert_eq!(
        (code, io.err[0].as_str()),
        (1, "registry not allowed: quay.io (add it under registries)")
    );
    let (code, _) = pull(&e, "debian:nope", &["linux/amd64"], false).await;
    assert_eq!(code, 1);

    let dir = tempfile::tempdir().unwrap();
    let off = config_in("cache: false\n", dir.path());
    let mut io = TestIo::default();
    let cmd = PullCommand {
        image: "debian".into(),
        platforms: vec![],
        all_platforms: false,
    };
    assert_eq!(pull::run(&cmd, &off, &mut io).await, 1);
    assert_eq!(cli::run(&CacheCommand::List, &off, &mut io).await, 1);
}
