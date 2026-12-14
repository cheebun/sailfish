//! Access log (SPEC O1–O4).
//!
//! One line per request at `info`:
//! `access ip=<client> [via=<peer>] fam=IPv4|IPv6 user=<sub|-> method=… path=…
//!  ns=<ns|-> status=… dur=<ms>ms cat=<class> cache=<…> send=<…> ua="…"`
//!
//! Never logged: Authorization headers, tokens, passwords, query strings (O4).

use std::net::IpAddr;

use crate::util::{Cidr, any_contains, canonical_ip};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAddr {
    pub ip: IpAddr,
    /// The TCP peer, when it is a trusted proxy that named another client.
    pub via: Option<IpAddr>,
}

/// The real client: the peer, or the rightmost `X-Forwarded-For` entry when
/// the peer is a trusted proxy (O2). An unparsable entry falls back to the peer.
pub fn resolve_client(peer: IpAddr, xff: Option<&str>, trusted: &[Cidr]) -> ClientAddr {
    let peer = canonical_ip(peer);
    let direct = ClientAddr {
        ip: peer,
        via: None,
    };
    let Some(xff) = xff else { return direct };
    if !any_contains(trusted, peer) {
        return direct;
    }
    let Some(last) = xff.split(',').map(str::trim).rfind(|s| !s.is_empty()) else {
        return direct;
    };
    let bare = if let Some(rest) = last.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(h, _)| h)
    } else if last.matches(':').count() == 1 {
        last.split_once(':').map_or(last, |(h, _)| h)
    } else {
        last
    };
    match bare.parse::<IpAddr>() {
        Ok(ip) => ClientAddr {
            ip: canonical_ip(ip),
            via: Some(peer),
        },
        Err(_) => direct,
    }
}

/// Coarse request class, enough to tell real pulls from scanner noise.
pub fn classify(path: &str) -> &'static str {
    match path {
        "/auth/token" => return "auth",
        "/healthz" | "/readyz" => return "health",
        "/v2" | "/v2/" => return "v2ping",
        _ => {}
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return "other";
    };
    let mut parts = rest.rsplitn(3, '/');
    let (last, kind, name) = (parts.next(), parts.next(), parts.next());
    match (name, kind, last) {
        (Some(n), Some("tags"), Some("list")) if !n.is_empty() => "tags",
        (Some(n), Some("manifests"), Some(l)) if !n.is_empty() && !l.is_empty() => "manifest",
        (Some(n), Some("blobs"), Some(l)) if !n.is_empty() && !l.is_empty() => "blob",
        _ => "other",
    }
}

/// Strip control characters and cap the length (O3).
pub fn sanitize(v: &str, max: usize) -> String {
    let clean: String = v.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > max {
        format!("{}...", clean.chars().take(max).collect::<String>())
    } else {
        clean
    }
}

pub struct Entry<'a> {
    pub addr: ClientAddr,
    pub user: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
    pub ns: Option<&'a str>,
    pub status: u16,
    pub dur_ms: u128,
    pub cache: Option<&'a str>,
    pub send: Option<&'a str>,
    pub user_agent: &'a str,
}

pub fn format(e: &Entry<'_>) -> String {
    let mut f = vec![format!("ip={}", e.addr.ip)];
    if let Some(v) = e.addr.via {
        f.push(format!("via={v}"));
    }
    f.push(format!(
        "fam={}",
        if e.addr.ip.is_ipv4() { "IPv4" } else { "IPv6" }
    ));
    f.push(format!(
        "user={}",
        e.user.map_or("-".into(), |u| sanitize(u, 64))
    ));
    f.push(format!("method={}", sanitize(e.method, 16)));
    f.push(format!("path={}", sanitize(e.path, 256)));
    f.push(format!(
        "ns={}",
        e.ns.filter(|s| !s.is_empty())
            .map_or("-".into(), |n| sanitize(n, 64))
    ));
    f.push(format!("status={}", e.status));
    f.push(format!("dur={}ms", e.dur_ms));
    f.push(format!("cat={}", classify(e.path)));
    f.push(format!("cache={}", e.cache.unwrap_or("-")));
    f.push(format!("send={}", e.send.unwrap_or("-")));
    let ua = if e.user_agent.is_empty() {
        "-"
    } else {
        e.user_agent
    };
    f.push(format!("ua=\"{}\"", sanitize(ua, 96).replace('"', "'")));
    format!("access {}", f.join(" "))
}
