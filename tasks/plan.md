# Implementation Plan: sailfish V1

Source spec: [SPEC.md](../SPEC.md) (approved 2026-12-11). Intent: [docs/intent/sailfish.md](../docs/intent/sailfish.md).
Tasks: [tasks/todo.md](todo.md). Legacy: the Bun/TypeScript accelerator described in SPEC.md (source not published).

## Overview

Rewrite the accelerator in Rust (hyper + tokio + reqwest; no axum, see SPEC Tech Stack), add the blob cache (local or S3 storage, SQLite or PostgreSQL metadata, single or multiple replicas) and the apt-style cache CLI, and ship it like `cheebun/ip`: 6-platform distroless image, Helm chart (OCI + HTTP), release-please. The whole spec ships as the first release, `v0.1.0`.

## Architecture Decisions

- **Walking skeleton first, cross-build second.** The 6-platform glibc cross build (with SQLite compiled from C by sqlx and the TLS backend) is proven on a trivial binary (Task 2) before real logic exists.
- **Offline test harness early.** A fake upstream registry and fake CDN (`tests/support/`, reached through `registries.<key>.endpoint`) land with the first proxying task (Task 4); every later task adds its rule tests against it. No test touches the internet.
- **Rule IDs drive tests.** Each task lists the rule IDs it implements; its tests are named after them (`a5_…`). A task is done when every listed ID has a passing test. A script (Task 12) lists rule IDs without a test.
- **One place for the credential boundary.** The upstream request builder (Task 4) is the only code that sets upstream headers; A9 is tested there and again end-to-end in Task 5.
- **Backends behind traits, local first.** `BlobStore` and `CacheDb` are defined in Task 9 with local + SQLite; cache logic (Tasks 10–12) only sees the traits. S3 and PostgreSQL (Tasks 13–14) are added afterwards and must pass the same test suite, which runs once per available backend combination.
- **Zero-copy hits through a placeholder protocol.** hyper cannot send a file descriptor, so local cache hits on Linux go out with `sendfile` via a per-connection I/O wrapper (SPEC Z, after ScalWS ADR-0027). The own `hyper-util` accept loop that makes this possible is built in Task 1, the zero-copy path in Task 10b.
- **Real S3 and PostgreSQL only where available.** Locally the backend tests skip unless `SAILFISH_TEST_S3` / `SAILFISH_TEST_POSTGRES_URL` are set; CI provides both as service containers (Task 15).
- **Image builds and kind run on GitHub Actions only.** Locally: `cargo fmt/clippy/test` and `helm lint/template` (no Docker, kind or kubectl on the owner's Mac).
- **Commits:** Conventional Commits, one task per commit where possible (`feat:`, `test:`, `ci:`, `docs:`). Push, tag, visibility and repo-setting commands are shown to the owner before running.

## Dependency Graph

```
1 skeleton + CI ── 2 Dockerfile + 6-platform image ───────────────────────────────────────┐
1 ── 3 config ── 4 routing + proxy + harness ─┬─ 5 client auth ─┐                          │
                                              ├─ 6 upstream auth ├─ 8 access log           │
                                              └─ 7 redirects ────┘                         │
     3 ── 9 store + db (local, sqlite) ── 10 cache serving ── 10b zero-copy ── 11 eviction ── 12 cache CLI  │
                                                     │                           │         │
                              13 S3 store ───────────┤                           │         │
                              14 PostgreSQL db ──────┴── 15 CI services ── 16 multi-replica│
                                                                                 │         │
                        17 chart + kind CI ── 18 README ── 19 release workflow ──┴─────────┘
                                                   └── 20 k3s acceptance ── 21 public + v0.1.0
```

Parallel-safe: 5 ∥ 6 ∥ 7 after Task 4; 9 ∥ 5–8; 13 ∥ 14 after Task 12.

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Private repo on the free plan: 2,000 Actions minutes/month; the 6-platform QEMU matrix costs roughly an hour per run | High | Q1: while private, the image matrix runs on `workflow_dispatch` and releases only; `rust` (with service containers) and `chart` run on every push |
| GitHub Pages is not available for private repos on the free plan, so the HTTP chart repo cannot be published while private | High | Q2: go public before the first release (Task 21); the OCI chart works either way |
| SQLite (C) or the TLS backend fails to cross-compile for riscv64 / s390x / ppc64le / arm | High | Task 2 builds the skeleton with sqlx-sqlite and reqwest already linked |
| Streaming tee + single flight (C4, C6) is subtle: races between leader, followers, commit and eviction | High | Dedicated tests with an injectable slow upstream; eviction skips in-flight digests (E6) |
| Z2 depends on hyper queuing body buffers unchanged (`writev(true)`); a hyper update could silently change it | High | Z5 guard tests compare bytes on every response shape and fail loudly; `cache.zero_copy: false` as a runtime off switch; hyper pinned in `Cargo.lock` |
| S3 semantics differ from local files (no atomic rename, eventual listing, multipart limits) | Med | Commit = upload of the verified staging file; the metadata row is the source of truth; orphan sweep tolerates lag; tests run against a real S3-compatible server |
| SQLite and PostgreSQL SQL drift apart | Med | Same logical schema, one trait, the full cache suite runs against both |
| Two replicas evict concurrently and over-delete | Med | PostgreSQL advisory lock around each sweep (E3); multi-replica test |
| No maintained S3 server image for CI (MinIO community archived) | Med | Resolved 2026-12-14: RustFS 1.0.7 (owner decision), pinned in `ci.yml` |
| containerd behaviour differs from the fake registry (POST token form, header expectations) | Med | Task 20 tests with real k3s; the fake registry follows the legacy behaviour seen in curl tests |
| Upstream token cache keyed wrongly leaks a credentialed token to an anonymous path | Med | Key includes credential identity (U4); test with two registries, one with `auth` |
| Docker Hub rate limits in the CI kind test | Low | One small image; anonymous pull once per run |
| `/var/lib/sailfish` not writable for the bare binary | Low | K11 error message names the fix; image ships the directory |

## Open Questions (all resolved)

1. **CI while private.** Run the 6-platform image matrix only on `workflow_dispatch` and releases until the repo is public? (Recommended; every push still runs fmt/clippy/test and the chart job.) **Resolved:** yes, as `image.yml` (image-relevant changes and by hand); kept after going public.
2. **When to go public.** The intent says "only when everything is done". The HTTP chart repo needs Pages, which needs a public repo on the free plan. Proposed: public after Task 20 (real k3s acceptance) and before tagging v0.1.0. **Resolved:** v0.1.0 was released while still private, then the repository went public the same day (2026-12-15) after Task 20 passed.
3. **Where Task 20 runs.** On the owner's k3s cluster, next to the legacy service (different hostname/port), with the owner running the cluster-side commands. The multi-replica part needs an S3 store and a PostgreSQL there (CloudNativePG / Garage or a cloud object store). **Resolved:** done on the owner's cluster with a temporary RustFS and a temporary CloudNativePG cluster, both removed afterwards.
