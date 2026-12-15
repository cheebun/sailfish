# sailfish

A self-hostable pull-through accelerator for Docker Hub, GHCR, Quay, registry.k8s.io and other container registries. containerd, Docker and CRI-O use it as a registry mirror. sailfish fetches from the upstream registry, optionally with your own upstream account. It caches blobs on local disk or in S3, and can require clients to log in.

```
containerd ──/v2/...?ns=docker.io──▶ sailfish ──▶ registry-1.docker.io
           ◀────── manifest / blob ─┘    │  └──▶ CDN (followed, or handed to the client)
                                         └──▶ blob cache (local | s3) + metadata (sqlite | postgres)
```

- **Pull only.** It does not accept pushes or serve `_catalog`.
- **Cached content is verified.** Blobs, and manifests requested by digest, are stored only after their SHA-256 matches the digest. One upstream download per blob serves every client asking for it at the same time. Cache hits on Linux go out with `sendfile(2)`.
- **Client logins.** You can define client accounts in the configuration. Clients log in through the standard registry token flow and get short-lived tokens. Client credentials never go upstream.
- **Cache management.** Old and least recently used entries are cleaned up automatically. Apt-style commands handle the rest by hand: `sailfish cache remove|clean|list|stats|pull`.
- **Deployment.** It ships as a single 8 MB binary and a distroless image for six platforms. The Helm chart scales to several replicas when the cache is on S3 + PostgreSQL.

The behaviour is specified rule by rule in [SPEC.md](SPEC.md); every rule has a test.

## Quick start

Docker:

```sh
docker run -d --name sailfish -p 8080:8080 -v sailfish:/var/lib/sailfish ghcr.io/cheebun/sailfish:0.1.0
curl http://127.0.0.1:8080/v2/          # {}
```

Without a configuration file, sailfish uses these defaults:
- anyone may pull;
- the 25 built-in registries are allowed;
- the cache is on, under `/var/lib/sailfish`, with a 10 GiB limit and a 7-day maximum age.

Binary (glibc Linux, built on Debian 13; `ARCH` is one of amd64, arm64, armv7, riscv64, ppc64le, s390x):

```sh
V=0.1.0 ARCH=amd64
curl -fsSL --remote-name-all https://github.com/cheebun/sailfish/releases/download/v$V/sailfish-$V-linux-$ARCH.tar.gz{,.sha256}
sha256sum -c sailfish-$V-linux-$ARCH.tar.gz.sha256
tar -xzf sailfish-$V-linux-$ARCH.tar.gz sailfish && sudo install sailfish /usr/local/bin/
sailfish --config /etc/sailfish/sailfish.yaml
```

The binary needs `/var/lib/sailfish` to be writable. Alternatively, set `cache.storage.local.dir` and `cache.database.sqlite.path` to another directory, or `cache: false`.

## Configuration

One YAML (or JSON) file. [sailfish.example.yaml](sailfish.example.yaml) shows every key with comments. The essentials:

```yaml
users:                         # present ⇒ every pull needs a login
  - {username: node-1, password: "at-least-8-chars"}
registries:                    # the allow-list; absent ⇒ 25 built-in registries
  docker.io:
    auth: {username: me, password: dckr_pat_…}   # sailfish's own upstream account
  ghcr.io: {}
cache: {max_size: 50GiB, max_age: 14d}           # or cache: false
```

- **Several files.** Pass `--config` more than once, or set `SAILFISH_CONFIG=a.yaml:b.yaml`. Files merge by top-level key, and later files win.
- **Secrets in files.** Every secret key `X` also accepts `X_file`.
- **Reload.** `kill -HUP` applies a changed configuration. An invalid one is rejected as a whole, and the running configuration stays.
- **Errors.** Any configuration error refuses to start with a message naming the key.

Expose sailfish over **HTTPS**. Clients send their password to it, and it serves plain HTTP itself.

## Clients

### k3s

Put this in `/etc/rancher/k3s/registries.yaml` on every node, then restart `k3s` / `k3s-agent`:

```yaml
mirrors:
  docker.io:
    endpoint: ["https://hub.example.com"]
  ghcr.io:
    endpoint: ["https://hub.example.com"]
  quay.io:
    endpoint: ["https://hub.example.com"]
  registry.k8s.io:
    endpoint: ["https://hub.example.com"]
configs:
  hub.example.com:
    auth: {username: node-1, password: "…"}      # only with users
```

### containerd (`/etc/containerd/certs.d/docker.io/hosts.toml`)

```toml
server = "https://registry-1.docker.io"

[host."https://hub.example.com"]
  capabilities = ["pull", "resolve"]
```

containerd adds `?ns=docker.io` to each request, and sailfish uses it to pick the upstream registry.

## Behind a reverse proxy

caddy:

```caddyfile
hub.example.com {
	reverse_proxy 127.0.0.1:8080 {
		flush_interval -1      # stream blobs as they arrive
	}
}
```

- **Tuning for large blobs.** Turn off response buffering and response timeouts. Raise body-size limits. For ingress-nginx, set `proxy-body-size: "0"`, `proxy-read-timeout: "3600"` and `proxy-buffering: "off"`.
- **Client addresses.** sailfish believes `X-Forwarded-For` only from `trusted_proxies` (default: loopback). Behind an ingress, add the ingress's addresses so the access log shows real clients.
- **Proxies that rewrite `Host`.** nginx does this by default. In that case, set `public_origin`.

## Cache

```sh
sailfish cache list                       # what is cached, per image
sailfish cache stats                      # size, hit ratio, traffic saved
sailfish cache pull nginx:1.27            # fill ahead of time (--platform, --all-platforms)
sailfish cache remove debian              # objects only debian uses (--with-shared for the rest)
sailfish cache clean                      # everything
```

- **Confirmation.** `remove` and `clean` list what they will delete and ask `[y/N]`. Use `-y` to skip the question, or `--dry-run` to only print the list.
- **Configuration.** These commands read the same configuration as the server.
- **Running alongside the server.** It is safe to run them while the server runs.

Automatic cleanup happens in two ways:
- **Size limit.** When the cache exceeds `max_size`, the least recently used objects go until it is at 90 %.
- **Age limit.** Objects unused for `max_age` are deleted hourly.

## Kubernetes (Helm)

```sh
kubectl create secret generic sailfish-config --from-file=sailfish.yaml   # users, registries, …
helm install sailfish oci://ghcr.io/cheebun/charts/sailfish --version 0.1.0 \
  --set existingConfigSecret=sailfish-config
# or: helm repo add sailfish https://cheebun.github.io/sailfish && helm install sailfish sailfish/sailfish …
```

**One replica (default).** The blobs and the SQLite database each live on a PersistentVolumeClaim (the cluster default storage class: local-path on k3s). The Deployment uses `Recreate`.

**Several replicas.** They need a shared cache:

```yaml
replicaCount: 2
cache:
  storage:
    type: s3
    s3: {endpoint: http://rustfs.storage:9000, region: us-east-1, bucket: sailfish,
         existingSecret: sailfish-s3}          # keys access-key, secret-key
  database:
    type: postgres
    postgres: {existingSecret: sailfish-db-app}   # key uri: a CloudNativePG <cluster>-app Secret works as is
```

The chart refuses any other multi-replica setup.

- **Secrets.** Credentials only ever come from Secrets mounted as files. To keep passwords out of a values file in git, put your `sailfish.yaml` into a Secret and set `existingConfigSecret`.
- **Token secret.** The chart generates the token secret, keeps it across upgrades and leaves it in place on uninstall.
- **What it deploys.** The chart deploys sailfish only. For PostgreSQL use [CloudNativePG](https://cloudnative-pg.io). For S3 use [RustFS](https://github.com/rustfs/rustfs), [Garage](https://garagehq.deuxfleurs.fr) or a cloud object store. The MinIO community edition repository is archived, and Bitnami's free images are discontinued.

NOTES after install print the `registries.yaml` snippet and the cache commands (`kubectl exec deploy/sailfish -- sailfish cache stats`).

## Observability

- **Access log.** One line per request:
  `access ip=… [via=…] fam=IPv4 user=node-1 method=GET path=/v2/… ns=docker.io status=200 dur=3ms cat=blob cache=hit send=sendfile ua="…"`.
  Passwords, tokens and query strings are never logged.
- **Health checks.** `/healthz` (process up) and `/readyz` (cache database answers).
- **Metrics.** `/metrics` serves Prometheus metrics. It is off by default; enable it with `metrics: {enabled: true, allow: [...]}`.

## Development

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
scripts/rule-coverage.sh                   # every SPEC rule ID has a test
SAILFISH_TEST_S3=http://key:secret@127.0.0.1:9000/bucket \
SAILFISH_TEST_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1/postgres cargo test
```

- **Offline by default.** Tests run against a fake upstream registry. No test touches the internet.
- **CI coverage.** CI also runs the suite on RustFS and PostgreSQL. It builds the image for linux/amd64, arm64, arm/v7, riscv64, ppc64le and s390x, and installs the chart in kind.

## License

MIT
