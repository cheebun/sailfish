//! The startup line (SPEC O5) and the reload summary: never secrets.

use crate::VERSION;
use crate::config::Config;

/// The startup line (O5): no secrets.
pub fn startup_line(cfg: &Config, objects: Option<(i64, i64)>) -> String {
    let flagged: Vec<String> = cfg
        .registries
        .iter()
        .filter_map(|r| {
            let mut f = Vec::new();
            if r.custom_endpoint {
                f.push(format!("endpoint={}", r.origin));
            }
            if r.auth.is_some() {
                f.push("auth".into());
            }
            if !r.direct.is_empty() {
                f.push(format!("direct={}", r.direct.len()));
            }
            if !r.cache {
                f.push("no-cache".into());
            }
            (!f.is_empty()).then(|| format!("{}({})", r.key, f.join(",")))
        })
        .collect();
    let auth = if cfg.auth_enabled() {
        let random = if cfg.token_secret.is_none() {
            ", random token secret"
        } else {
            ""
        };
        format!(
            "{} users, tokens {}{random}",
            cfg.users.len(),
            cfg.token_ttl_text
        )
    } else {
        "off (anyone may pull)".into()
    };
    let cache = match (&cfg.cache, objects) {
        (Some(c), Some((n, bytes))) => format!(
            "local {} (sqlite {}), {n} objects / {:.1} MiB, max {}, age {}, zero-copy {}",
            c.dir.display(),
            c.sqlite_path.display(),
            bytes as f64 / 1048576.0,
            c.max_size_text,
            c.max_age_text,
            if c.zero_copy { "on" } else { "off" }
        ),
        (Some(c), None) => format!(
            "local {} (sqlite {})",
            c.dir.display(),
            c.sqlite_path.display()
        ),
        (None, _) => "off".into(),
    };
    let regs = format!(
        "{} ({}){}",
        cfg.registries.len(),
        if cfg.registries_from_defaults {
            "built-in defaults"
        } else {
            "configured"
        },
        if flagged.is_empty() {
            String::new()
        } else {
            format!("; {}", flagged.join(" "))
        }
    );
    let metrics = if cfg.metrics.enabled {
        format!("/metrics for {}", cfg.metrics.allow_text.join(", "))
    } else {
        "off".into()
    };
    format!(
        "sailfish {VERSION}\n  Config:     {}\n  Listen:     {}\n  Auth:       {auth}\n  Registries: {regs}\n  \
         Proxies:    {}\n  Log level:  {}\n  Metrics:    {metrics}\n  Cache:      {cache}",
        cfg.sources.join(", "),
        cfg.listen,
        if cfg.trusted_proxies_text.is_empty() {
            "none trusted".into()
        } else {
            cfg.trusted_proxies_text.join(", ")
        },
        cfg.log_level.as_str(),
    )
}
