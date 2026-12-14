//! Built-in defaults (SPEC Appendix A, K1, K11).

/// Registries allowed when `registries` is absent (Appendix A). Every entry
/// answered the registry API at `https://<host>/v2/` on 2026-12-11
/// (`k8s.gcr.io` redirects to `registry.k8s.io`).
pub const DEFAULT_REGISTRIES: &[&str] = &[
    "docker.io",
    "quay.io",
    "ghcr.io",
    "gcr.io",
    "us.gcr.io",
    "eu.gcr.io",
    "asia.gcr.io",
    "k8s.gcr.io",
    "registry.k8s.io",
    "us-docker.pkg.dev",
    "europe-docker.pkg.dev",
    "asia-docker.pkg.dev",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "nvcr.io",
    "icr.io",
    "us.icr.io",
    "registry.gitlab.com",
    "docker.cloudsmith.io",
    "registry.digitalocean.com",
    "rg.fr-par.scw.cloud",
    "registry.jujucharms.com",
    "registry.redhat.io",
    "registry.access.redhat.com",
    "docker.elastic.co",
];

/// Docker Hub is reachable under three names; all mean the registry `docker.io` (G1).
pub const DOCKER_HUB_ALIASES: &[&str] = &["docker.io", "index.docker.io", "registry-1.docker.io"];

pub const DEFAULT_LISTEN: &str = "[::]:8080";
pub const DEFAULT_TRUSTED_PROXIES: &[&str] = &["127.0.0.1/32", "::1/128"];
pub const DEFAULT_METRICS_ALLOW: &[&str] = &["127.0.0.1/32", "::1/128"];
pub const DEFAULT_CACHE_DIR: &str = "/var/lib/sailfish/blobs";
pub const DEFAULT_SQLITE_PATH: &str = "/var/lib/sailfish/cache.db";
/// Where S3 downloads are staged and verified before the upload (C7).
pub const DEFAULT_STAGING_DIR: &str = "/var/lib/sailfish/staging";
pub const DEFAULT_MAX_SIZE: &str = "10GiB";
pub const DEFAULT_MAX_AGE: &str = "7d";
pub const DEFAULT_TOKEN_TTL: &str = "15m";

/// Minimum client password length (K4; lowered from 16 on 2026-12-14).
pub const MIN_PASSWORD_LENGTH: usize = 8;
/// Minimum configured token secret length (K5).
pub const MIN_TOKEN_SECRET_LENGTH: usize = 32;

/// Canonical registry key: Docker Hub aliases fold into `docker.io` (G1).
pub fn canonical_registry(key: &str) -> &str {
    if DOCKER_HUB_ALIASES.contains(&key) {
        "docker.io"
    } else {
        key
    }
}
