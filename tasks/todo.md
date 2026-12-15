# Tasks: sailfish V1

Plan: [tasks/plan.md](plan.md). Spec: [SPEC.md](../SPEC.md). Rule IDs refer to the spec; each listed ID needs a test named after it.
Locally: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`, `helm lint --strict charts/sailfish`. Image builds and kind run on GitHub Actions.

## Phase 1: Skeleton and cross-build (fail fast)

- [x] **Task 1: Walking skeleton + CI (Rust checks)** *(done 2026-12-14, `439dc22`)*
  - Description: Re-check the Tech Stack versions. Cargo project (`license = "MIT"`), `rust-toolchain.toml` (1.100.1). clap CLI: `serve` (default), `cache remove`, `cache clean` (stubs), `--config`/`SAILFISH_CONFIG`. router (no axum, see SPEC Tech Stack) with `/healthz`, `/readyz` (always ok for now), `/v2/` → `{}`; served by an own `hyper-util` accept loop in `src/server.rs` (so Task 10b can wrap the connection I/O; HTTP/1 `writev(true)`); listen `[::]:8080`; header read timeout; graceful shutdown ≤ 25 s. Link sqlx (sqlite) and reqwest now so Task 2 cross-builds them. `ci.yml` job `rust`: fmt, clippy, test; actions pinned by verified SHA.
  - Rules: R1, R4 (unauthenticated form), T1–T3
  - Acceptance: `curl localhost:8080/healthz` → `ok`; router tests pass.
  - Files: `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `src/main.rs`, `src/server.rs`, `src/lib.rs`, `tests/http.rs`, `.github/workflows/ci.yml`
  - Size: M · Depends on: none

- [x] **Task 2: Multi-platform Dockerfile + smoke** *(done 2026-12-14, `439dc22`; image matrix in `image.yml`, runs on image-relevant changes and by hand, Q1)*
  - Description: As in `cheebun/ip`: builder `rust:1.100-slim-trixie` cross-compiling with Debian cross GCC (also used by sqlx's bundled SQLite), runtime `gcr.io/distroless/cc-debian13:nonroot` with an empty `/var/lib/sailfish` owned by 65532. `scripts/smoke.sh`: starts as non-root with no config, `/healthz`, `/v2/`, cache directory created. `ci.yml` job `image` (6-platform matrix, QEMU, buildx, GHA cache), trigger per Q1.
  - Rules: K11 (image part)
  - Acceptance: all 6 platforms build and pass smoke.
  - Files: `Dockerfile`, `.dockerignore`, `scripts/smoke.sh`, `.github/workflows/ci.yml`
  - Size: M · Depends on: 1

### Checkpoint A
- [x] Skeleton passes smoke on all 6 platforms; any platform caveat reported to the owner *(2026-12-14: all six pass with rustls + ring, about 5 min each; no caveats)*

## Phase 2: Accelerator without cache (legacy parity)

- [x] **Task 3: Configuration** *(done 2026-12-14, `cd0bcd2`)*
  - Description: Schema with unknown-key rejection, file merge by top-level key, `*_file`, every validation rule (all storage and database kinds parsed and validated), cache defaults, `cache: false`, Appendix A in `src/defaults.rs`. Startup line.
  - Rules: K1–K11, K13, G2 (list part), O5
  - Acceptance: every validation error names its key; no-config run uses defaults.
  - Files: `src/config.rs`, `src/defaults.rs`, `src/main.rs`, `tests/config.rs`
  - Size: M · Depends on: 1

- [x] **Task 4: Routing, names, plain proxying + test harness** *(done 2026-12-14, `cd0bcd2`)*
  - Description: `tests/support/`: fake upstream registry and fake CDN on loopback with request recording. Routes and their order, error bodies, `?ns=` selection and aliases, name grammar, `library/` prefix, upstream request builder (only place setting upstream headers), response pass-through, 502 handling, timeouts.
  - Rules: R3 (405 part), R4–R13, G1–G5, U1, U2, U6, U7
  - Acceptance: manifests, blobs and tag lists proxied from the fake registry; a non-allowed registry gets `403 DENIED`.
  - Files: `src/routes.rs`, `src/reference.rs`, `src/upstream/mod.rs`, `tests/support/**`, `tests/routes.rs`, `tests/upstream.rs`
  - Size: L · Depends on: 3

- [x] **Task 5: Client authorization** *(done 2026-12-14, `cd0bcd2`)*
  - Description: Token format, Basic and POST form, constant-time checks with decoy, gate with challenge, public origin, random or configured secret, auth log events.
  - Rules: R3, A1–A9, O6
  - Acceptance: full containerd-style dance against the router; A9 end-to-end: the fake upstream never sees a client credential in any request.
  - Files: `src/auth.rs`, `src/routes.rs`, `tests/auth.rs`
  - Size: M · Depends on: 4

- [x] **Task 6: Upstream authorization** *(done 2026-12-14, `cd0bcd2`)*
  - Description: Reactive Bearer/Basic challenge flow, credentials only to https realms (or an http `endpoint`), token cache keyed by credential identity, failure handling.
  - Rules: U3, U4, U5
  - Acceptance: one token request per repository per token lifetime; wrong credentials surface as upstream 401.
  - Files: `src/upstream/mod.rs`, `src/upstream/token.rs`, `tests/upstream_auth.rs`
  - Size: M · Depends on: 4

- [x] **Task 7: Redirects** *(done 2026-12-14, `cd0bcd2`)*
  - Description: `direct` pattern matching, redirect pass-through, following (relative Location, 5 hops, Authorization dropped across hosts).
  - Rules: D1–D3
  - Files: `src/upstream/redirect.rs`, `tests/redirect.rs`
  - Size: S · Depends on: 4

- [x] **Task 8: Access log** *(done 2026-12-14, `cd0bcd2`)*
  - Description: One line per request, client address with `trusted_proxies`, sanitising, `log_level`, nothing secret logged.
  - Rules: O1–O4, O7
  - Acceptance: log capture tests, including a token request whose query string and Authorization never appear.
  - Files: `src/accesslog.rs`, `src/main.rs`, `tests/accesslog.rs`
  - Size: S · Depends on: 5, 6, 7

### Checkpoint B
- [x] CI green; manual run of the binary against the real Docker Hub and ghcr.io (manifest + blob via curl) shown to the owner *(2026-12-14: docker.io, ghcr.io, quay.io, registry.k8s.io)*
- [x] Review with the owner before the cache work *(implemented together; reviewed after, 2026-12-14)*

## Phase 3: Blob cache on local + SQLite

- [x] **Task 9: Backend traits, local store, SQLite metadata** *(done 2026-12-14; with the second backends (Tasks 13/14) the abstraction became two enums, `Store` (local | s3) and `Db` (sqlite | postgres), instead of traits)*
  - Description: `BlobStore` trait (stage, commit, open with range, delete, list for orphans) + local implementation (`.partial/` staging, atomic rename, startup cleanup); `CacheDb` trait + SQLite implementation with embedded migrations (`blobs`, `blob_refs`). `/readyz` checks the database. Shared backend test suite, parameterised by backend.
  - Rules: C7, C8, R2
  - Files: `src/cache/storage.rs`, `src/cache/db.rs`, `migrations/sqlite/**`, `tests/cache_store.rs`
  - Size: M · Depends on: 3

- [x] **Task 10: Cache serving** *(done 2026-12-14, `cd0bcd2`)*
  - Description: Eligibility, hits with Range/HEAD, missing-object recovery, streaming tee with digest and length verification, commit order, single flight with followers on the staging file, leader continues after client disconnect, bypass for `cache: false` registries.
  - Rules: C1–C6, C9, C10, D4
  - Acceptance: corrupt blob never committed; N concurrent requests → one upstream fetch; hit served with the upstream unreachable.
  - Files: `src/cache/mod.rs`, `src/routes.rs`, `tests/cache.rs`
  - Size: L · Depends on: 7, 9

- [x] **Task 10b: Zero-copy hits** *(done 2026-12-14, `cd0bcd2`)*
  - Description: Read ScalWS ADR-0027 and re-check hyper's HTTP/1 write strategy in the pinned version first. Per-connection region FIFO and placeholder `Bytes`; I/O wrapper (`writev` for buffers, non-blocking `rustix` `sendfile` for placeholders, tokio write readiness); zero-copy body for local hits ≥ 64 KiB incl. single ranges; `cache.zero_copy` switch; `send=` in the access log.
  - Rules: Z1–Z5
  - Acceptance: guard tests pass on macOS (bytes) and Linux CI (bytes + `send=sendfile`); a placeholder without a region closes the connection.
  - Files: `src/server.rs`, `src/cache/zerocopy.rs`, `src/cache/mod.rs`, `src/accesslog.rs`, `tests/zerocopy.rs`
  - Size: M · Depends on: 10

- [x] **Task 11: Automatic cleanup** *(done 2026-12-14, `cd0bcd2`)*
  - Description: LRU to 90 % after commit and hourly; `max_age`; orphans; in-flight skip; injectable clock. Sweep lock hook in `CacheDb` (no-op for SQLite).
  - Rules: E1–E6
  - Files: `src/cache/evict.rs`, `tests/evict.rs`
  - Size: M · Depends on: 10b

- [x] **Task 12: Cache CLI + rule coverage script** *(done 2026-12-14, `cd0bcd2`)*
  - Description: Docker reference parsing, `remove` with shared/exclusive split and `--with-shared`, `clean`, prompt `[y/N]`, `-y`, `--dry-run`, non-terminal refusal, exit codes, output format. `scripts/rule-coverage.sh` lists spec rule IDs without a test.
  - Rules: L1–L7
  - Files: `src/cache/cli.rs`, `src/reference.rs`, `src/main.rs`, `tests/cli.rs`, `scripts/rule-coverage.sh`
  - Size: M · Depends on: 11

### Checkpoint C
- [x] All rule IDs except the S3/PostgreSQL-specific parts have passing tests on local + SQLite *(111 tests; on Linux CI the zero-copy tests run with real sendfile)*
- [x] Manual run: pull twice through the binary, second pull `cache=hit`; `sailfish cache remove` works on the result *(2026-12-14, alpine from Docker Hub)*

## Phase 4: S3, PostgreSQL, multiple replicas

- [x] **Task 13: S3 blob store** *(done 2026-12-14, `d828f49`)*
  - Description: `BlobStore` on object_store (endpoint, region, bucket, prefix, path style, credentials incl. `*_file`); local `staging_dir`, upload after verification (multipart for large blobs), ranged reads, orphan listing under `prefix`.
  - Rules: C7 (s3 part), E5 (s3 part)
  - Acceptance: the shared backend suite and the cache suite pass with S3 when `SAILFISH_TEST_S3` is set.
  - Files: `src/cache/storage.rs` (or `src/cache/storage/s3.rs`), `tests/cache_store.rs`
  - Size: M · Depends on: 12

- [x] **Task 14: PostgreSQL metadata** *(done 2026-12-14, `d828f49`; schema as idempotent statements under an advisory lock instead of sqlx migrations)*
  - Description: `CacheDb` on sqlx-postgres with its own migrations (applied under sqlx's migration lock), idempotent inserts, advisory lock around eviction sweeps, `/readyz` check.
  - Rules: C8 (postgres part), E3 (lock), R2
  - Acceptance: the cache and eviction suites pass with PostgreSQL when `SAILFISH_TEST_POSTGRES_URL` is set.
  - Files: `src/cache/db.rs` (or `src/cache/db/postgres.rs`), `migrations/postgres/**`, `tests/evict.rs`
  - Size: M · Depends on: 12

- [x] **Task 15: CI service containers** *(done 2026-12-14, `d828f49`: RustFS 1.0.7 (owner decision) + postgres 18.7, job `backends`)*
  - Description: Choose and version-pin an S3-compatible server image for CI (SeaweedFS or Garage; record the choice and why), plus PostgreSQL; `ci.yml` `rust` job runs the full suite against all four storage × database combinations.
  - Acceptance: CI shows each combination ran (not skipped).
  - Files: `.github/workflows/ci.yml`, `tests/support/**`
  - Size: S · Depends on: 13, 14

- [x] **Task 16: Multi-replica tests** *(done 2026-12-14, `tests/replicas.rs`)*
  - Description: Two app instances in one test sharing `token_secret`, S3 and PostgreSQL: a token from one is accepted by the other; a blob cached by one is a hit on the other; concurrent misses on both store one object; concurrent sweeps evict once.
  - Rules: A7 (shared secret), C6 (cross-replica part), E3
  - Files: `tests/replicas.rs`
  - Size: S · Depends on: 15

### Checkpoint D
- [x] `scripts/rule-coverage.sh` reports no missing rule IDs; CI green with all backend combinations *(2026-12-14; H1–H4 follow with the chart; s3+postgres leg runs the replica tests)*

## Phase 5: Packaging and release

- [x] **Task 17: Helm chart + CI chart job** *(done 2026-12-14, `987a317`; H1–H4 as `tests/chart.rs` (helm template), kind install in `ci.yml` job `chart` pulls busybox twice: miss, then hit with sendfile)*
  - Description: `charts/sailfish/` per spec H: Deployment (`Recreate` with PVCs), Service, Ingress, HTTPRoute, PDB when `replicaCount > 1`, config Secret, chart ConfigMap, token Secret via `lookup`, PVCs for local and sqlite, s3/postgres via existing Secrets mounted as files, staging emptyDir, NOTES with the k3s `registries.yaml` snippet and cache command. CI: lint, template per toggle with asserts, every H1 failure, kind install (local + sqlite) + pull a small image's manifest and blob through it.
  - Rules: H1–H4
  - Files: `charts/sailfish/**`, `.github/workflows/ci.yml`
  - Size: L · Depends on: 2, 16

- [x] **Task 18: README** *(done 2026-12-14)*
  - Description: What sailfish is, quick start (`docker run`, binary), full config reference, k3s `registries.yaml` and containerd `hosts.toml` examples, caddy/ingress notes (TLS, body size, timeouts, buffering), cache and CLI usage, single vs. multi-replica setups, CloudNativePG / Garage notes (MinIO archived, Bitnami images gone), Helm install (both sources), migrating from the legacy service.
  - Files: `README.md`, `sailfish.example.yaml`
  - Size: M · Depends on: 17

- [x] **Task 19: Release workflow** *(done 2026-12-15, `2db57a5`; Actions may open PRs, `gh-pages` created with an empty index; Pages waits for the repo to go public (Task 21); release PR #1 for 0.1.0 stays open until Task 21)*
  - Description: release-please (`Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, `Chart.yaml` version/appVersion), test on the tag, images by digest + smoke, manifest list `:X.Y.Z` + `:sha-<short>`, chart with pinned digest to OCI and GitHub Release + `gh-pages` index. Repo settings (Actions may open PRs), `gh-pages` branch and Pages *(owner confirms each command)*.
  - Files: `.github/workflows/release.yml`, `release-please-config.json`, `.release-please-manifest.json`
  - Size: M · Depends on: 17

## Phase 6: Acceptance and publish *(owner confirms the exact commands)*

- [x] **Task 20: Real k3s acceptance** *(done 2026-12-15 with the v0.1.0 release image and chart on the owner's k3s (2 nodes), namespace `sailfish`, removed afterwards. Upstream docker.io went through mako (`endpoint: https://hub.cheerlon.com` + `auth`), because the cluster cannot reach Docker Hub directly. Nodes pulled with real containerd (`ctr image pull --hosts-dir`), without touching `registries.yaml`. Single replica, local + SQLite: busybox:1.36.1 from chn-cluster-03 all `cache=miss`, then from chn-cluster-02 all `cache=hit` (the large layer `send=sendfile`). Two replicas on RustFS 1.0.7 + a temporary CloudNativePG cluster (its `-app` Secret used as is), one pod per node: a token from one pod accepted by the other; a blob fetched through one pod was a `cache=hit` on the other. Success Criteria 3 and 4 met.)*
  - Description: Deploy the CI image with the chart next to the legacy service. Single replica on local-path + SQLite: one node pulls through sailfish with client authorization, a second node pulls the same image and hits the cache. Two replicas on S3 + PostgreSQL: a token issued by one replica is accepted by the other.
  - Acceptance: Success Criteria 3 and 4.
  - Depends on: 17, 18

- [x] **Task 21: Go public + release v0.1.0** *(done 2026-12-15: v0.1.0 released from the private repo first (release PR #1; the tag was moved once, before anything was published, to include a test fix), then repository public, Pages on `gh-pages`, both ghcr packages public, Dependabot + secret scanning on. Verified anonymously: all 6 platforms of `ghcr.io/cheebun/sailfish:0.1.0`, `helm pull` from `oci://ghcr.io/cheebun/charts/sailfish` and from `https://cheebun.github.io/sailfish`)*
  - Description: Make the repo public (Q2), merge the release PR, watch the release; flip GHCR packages public if needed.
  - Acceptance: Success Criteria 1, 2, 5; anonymous `docker pull` for all 6 platforms; `helm pull` from both sources.
  - Depends on: 19, 20

### Checkpoint: Complete
- [x] All SPEC Success Criteria met *(2026-12-15)*
