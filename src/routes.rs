//! Request routing (SPEC R1–R13, G1–G5).
//!
//! Order for `/v2`: route and method (R8, R9) → client authorization (A5) →
//! registry selection (G1) → name validation (R12) → handler. The gate runs
//! before the allow-list check, so an unauthenticated client learns nothing
//! about which registries are allowed (R13).

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response};
use http_body::Body as HttpBody;

use crate::app::{App, Live};
use crate::auth;
use crate::cache::zerocopy::Regions;
use crate::cache::{Outcome, Served};
use crate::reference::{
    is_cacheable_digest, is_valid_digest, is_valid_name, is_valid_reference, is_valid_tag,
};
use crate::upstream::{ClientHeaders, UpstreamError};
use crate::util::{
    API_VERSION, Body, BoxError, any_contains, empty, full, header_str, query_param, reg_error,
    response, text,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2Route {
    Ping,
    Manifest { name: String, reference: String },
    Blob { name: String, digest: String },
    Tags { name: String },
}

/// Parse a `/v2` path (raw, as sent). None = not a pull route (R9).
pub fn parse_v2(path: &str) -> Option<V2Route> {
    if path == "/v2" || path == "/v2/" {
        return Some(V2Route::Ping);
    }
    let rest = path.strip_prefix("/v2/")?;
    if let Some(name) = rest.strip_suffix("/tags/list") {
        return (!name.is_empty()).then(|| V2Route::Tags {
            name: name.to_string(),
        });
    }
    let (head, last) = rest.rsplit_once('/')?;
    let (name, kind) = head.rsplit_once('/')?;
    if name.is_empty() || last.is_empty() {
        return None;
    }
    let last = crate::util::percent_decode(last)?;
    match kind {
        "manifests" => Some(V2Route::Manifest {
            name: name.to_string(),
            reference: last,
        }),
        "blobs" => Some(V2Route::Blob {
            name: name.to_string(),
            digest: last,
        }),
        _ => None,
    }
}

/// Per-request facts the access log needs.
#[derive(Default, Debug)]
pub struct Ctx {
    pub user: Option<String>,
    pub cache: Option<Outcome>,
    pub send: Option<&'static str>,
}

pub struct RequestInfo<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a HeaderMap,
    pub client: std::net::IpAddr,
    pub regions: Option<&'a Regions>,
}

fn head_or_get(m: &Method) -> bool {
    m == Method::GET || m == Method::HEAD
}

impl App {
    pub(crate) async fn route<B>(
        self: &Arc<Self>,
        live: &Live,
        req: &RequestInfo<'_>,
        body: B,
        ctx: &mut Ctx,
    ) -> Response<Body>
    where
        B: HttpBody<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        let path = req.path;
        if path == "/healthz" || path == "/readyz" {
            if !head_or_get(req.method) {
                return text(405, "method not allowed\n", &[("allow", "GET, HEAD")]);
            }
            if path == "/readyz"
                && let Some(c) = &self.cache
                && !c.ready().await
            {
                return text(503, "cache database unavailable\n", &[]);
            }
            return text(200, "ok\n", &[]);
        }
        if path == "/metrics" {
            return self.metrics_endpoint(live, req).await;
        }
        if path == auth::TOKEN_PATH {
            return self.token_endpoint(live, req, body, ctx).await;
        }
        if path == "/v2" || path.starts_with("/v2/") {
            return self.route_v2(live, req, ctx).await;
        }
        text(404, "not found\n", &[])
    }

    async fn token_endpoint<B>(
        &self,
        live: &Live,
        req: &RequestInfo<'_>,
        body: B,
        ctx: &mut Ctx,
    ) -> Response<Body>
    where
        B: HttpBody<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        let post = req.method == Method::POST;
        if req.method != Method::GET && !post {
            return text(405, "method not allowed\n", &[("allow", "GET, POST")]);
        }
        let r = auth::handle_token(&live.cfg, &live.secret, post, req.headers, body).await;
        let help = "Client token requests, by result.";
        match &r.user {
            Some(sub) => {
                // O6: info, never the password or the token.
                self.log.info(&format!(
                    "[Auth] token issued sub={} ip={} ttl={}s",
                    crate::accesslog::sanitize(sub, 64),
                    req.client,
                    live.cfg.token_ttl_secs
                ));
                self.metrics.inc(
                    "auth_token_requests_total",
                    help,
                    &[("result", "issued")],
                    1.0,
                );
            }
            None => {
                // Info, not warn: an unauthenticated token request is the
                // normal opening move of the protocol.
                self.log
                    .info(&format!("[Auth] token request rejected ip={}", req.client));
                self.metrics.inc(
                    "auth_token_requests_total",
                    help,
                    &[("result", "rejected")],
                    1.0,
                );
            }
        }
        ctx.user = r.user;
        r.res
    }

    async fn metrics_endpoint(&self, live: &Live, req: &RequestInfo<'_>) -> Response<Body> {
        let m = &live.cfg.metrics;
        if !m.enabled {
            return text(404, "not found\n", &[]);
        }
        if !any_contains(&m.allow, req.client) {
            return text(403, "forbidden\n", &[]);
        }
        if !head_or_get(req.method) {
            return text(405, "method not allowed\n", &[("allow", "GET, HEAD")]);
        }
        let gauges = match &self.cache {
            Some(c) => c.gauges().await,
            None => Vec::new(),
        };
        let body = if req.method == Method::HEAD {
            empty()
        } else {
            full(self.metrics.render(gauges))
        };
        response(
            200,
            &[("content-type", "text/plain; version=0.0.4; charset=utf-8")],
            body,
        )
    }

    async fn route_v2(
        self: &Arc<Self>,
        live: &Live,
        req: &RequestInfo<'_>,
        ctx: &mut Ctx,
    ) -> Response<Body> {
        let Some(r) = parse_v2(req.path) else {
            return reg_error(
                404,
                "UNSUPPORTED",
                "not supported by this accelerator (pull only)",
                &[],
            );
        };
        let tags = matches!(r, V2Route::Tags { .. });
        let allowed = if tags {
            req.method == Method::GET
        } else {
            head_or_get(req.method)
        };
        if !allowed {
            let allow = if tags { "GET" } else { "GET, HEAD" };
            return reg_error(
                405,
                "UNSUPPORTED",
                "only pulls are supported",
                &[("allow", allow)],
            );
        }

        let raw_name = match &r {
            V2Route::Ping => None,
            V2Route::Manifest { name, .. }
            | V2Route::Blob { name, .. }
            | V2Route::Tags { name } => Some(name.as_str()),
        };
        let scope = raw_name
            .filter(|n| is_valid_name(n))
            .map(|n| format!("repository:{n}:pull"));
        match auth::gate(&live.cfg, &live.secret, req.headers, scope.as_deref()) {
            Ok(user) => ctx.user = user,
            Err(res) => return res,
        }

        let Some(raw_name) = raw_name else {
            let body = if req.method == Method::HEAD {
                empty()
            } else {
                full("{}")
            };
            return response(
                200,
                &[("content-type", "application/json"), API_VERSION],
                body,
            );
        };

        let ns = query_param(req.query, "ns");
        let Some(reg) = live.cfg.resolve_registry(ns.as_deref()).cloned() else {
            let shown: String = ns.unwrap_or_default().chars().take(100).collect();
            return reg_error(
                403,
                "DENIED",
                &format!("registry not allowed: {shown}"),
                &[],
            );
        };
        if !is_valid_name(raw_name) {
            return reg_error(400, "NAME_INVALID", "invalid repository name", &[]);
        }
        let name = crate::reference::with_library_prefix(&reg.key, raw_name);

        match self.dispatch(req, &reg, &name, &r, ctx).await {
            Ok(res) => res,
            Err(e) => {
                self.log.warn(&format!("[Upstream] {}: {e}", reg.key));
                self.metrics.inc(
                    "upstream_errors_total",
                    "Upstream requests that failed before a response.",
                    &[("registry", &reg.key)],
                    1.0,
                );
                reg_error(502, "UNKNOWN", "upstream unavailable", &[])
            }
        }
    }

    async fn dispatch(
        self: &Arc<Self>,
        req: &RequestInfo<'_>,
        reg: &crate::config::Registry,
        name: &str,
        r: &V2Route,
        ctx: &mut Ctx,
    ) -> Result<Response<Body>, UpstreamError> {
        let head = req.method == Method::HEAD;
        let ch = ClientHeaders::from_request(req.headers);
        let up = &self.upstream;
        let ch = &ch;
        match r {
            V2Route::Ping => unreachable!("answered before"),
            V2Route::Tags { .. } => {
                // Only pagination goes upstream (G5); `ns` never does.
                let mut q = Vec::new();
                for k in ["n", "last"] {
                    if let Some(v) = query_param(req.query, k) {
                        q.push(format!("{k}={}", crate::util::form_encode(&v)));
                    }
                }
                let query = if q.is_empty() {
                    String::new()
                } else {
                    format!("?{}", q.join("&"))
                };
                up.fetch(
                    ch,
                    head,
                    reg,
                    name,
                    &format!("/v2/{name}/tags/list"),
                    &query,
                )
                .await
            }
            V2Route::Manifest { reference, .. } => {
                if !is_valid_reference(reference) {
                    return Ok(reg_error(400, "TAG_INVALID", "invalid tag or digest", &[]));
                }
                let upath = format!("/v2/{name}/manifests/{reference}");
                let upath = upath.as_str();
                let fetch = move || up.fetch(ch, head, reg, name, upath, "");
                let Some(cache) = &self.cache else {
                    return fetch().await;
                };
                if is_cacheable_digest(reference) {
                    let served = cache
                        .serve_manifest(head, reg, name, reference, fetch)
                        .await?;
                    return Ok(self.counted(req, ctx, "manifest", served));
                }
                if is_valid_tag(reference) {
                    return cache
                        .capture_tag_manifest(head, reg, name, fetch().await?)
                        .await;
                }
                fetch().await
            }
            V2Route::Blob { digest, .. } => {
                if !is_valid_digest(digest) {
                    return Ok(reg_error(400, "DIGEST_INVALID", "invalid digest", &[]));
                }
                let upath = format!("/v2/{name}/blobs/{digest}");
                let upath = upath.as_str();
                let fetch = move || up.fetch(ch, head, reg, name, upath, "");
                let Some(cache) = &self.cache else {
                    return fetch().await;
                };
                if !is_cacheable_digest(digest) {
                    return fetch().await;
                }
                let range = header_str(req.headers, "range");
                let zc = if cache.settings().zero_copy {
                    req.regions
                } else {
                    None
                };
                let served = cache
                    .serve_blob(head, range, reg, name, digest, zc, fetch)
                    .await?;
                Ok(self.counted(req, ctx, "blob", served))
            }
        }
    }

    fn counted(
        &self,
        req: &RequestInfo<'_>,
        ctx: &mut Ctx,
        kind: &str,
        served: Served,
    ) -> Response<Body> {
        ctx.cache = served.outcome;
        ctx.send = served.send;
        if let (Some(outcome), Some(cache)) = (served.outcome, &self.cache)
            && served.res.status().as_u16() < 400
        {
            let bytes = if req.method == Method::HEAD {
                0
            } else {
                header_str(served.res.headers(), "content-length")
                    .and_then(|l| l.parse().ok())
                    .unwrap_or(0)
            };
            cache.record(kind, outcome, bytes);
        }
        served.res
    }
}

/// Build a `RequestInfo` from a request and hand it to the router (the server and tests).
pub async fn handle<B>(
    app: &Arc<App>,
    req: Request<B>,
    peer: std::net::IpAddr,
    regions: Option<&Regions>,
) -> Response<Body>
where
    B: HttpBody<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    app.handle(req, peer, regions).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r5_r9_path_parsing() {
        assert_eq!(parse_v2("/v2/"), Some(V2Route::Ping));
        assert_eq!(parse_v2("/v2"), Some(V2Route::Ping));
        assert_eq!(
            parse_v2("/v2/library/alpine/manifests/latest"),
            Some(V2Route::Manifest {
                name: "library/alpine".into(),
                reference: "latest".into()
            })
        );
        assert_eq!(
            parse_v2("/v2/a/blobs/sha256%3Aab"),
            Some(V2Route::Blob {
                name: "a".into(),
                digest: "sha256:ab".into()
            })
        );
        assert_eq!(
            parse_v2("/v2/a/b/tags/list"),
            Some(V2Route::Tags { name: "a/b".into() })
        );
        assert_eq!(parse_v2("/v2/_catalog"), None);
        assert_eq!(parse_v2("/v2/a/blobs/uploads/"), None);
        assert_eq!(parse_v2("/v2/a/referrers/sha256:x"), None);
    }
}
