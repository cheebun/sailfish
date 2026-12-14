//! Repository names and image references (SPEC R12, G4, L1).

use crate::defaults::canonical_registry;

fn alnum(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// `[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*`
fn is_component(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    loop {
        let start = i;
        while i < b.len() && alnum(b[i]) {
            i += 1;
        }
        if i == start {
            return false;
        }
        if i == b.len() {
            return true;
        }
        match b[i] {
            b'.' => i += 1,
            b'_' => {
                i += 1;
                if i < b.len() && b[i] == b'_' {
                    i += 1;
                }
            }
            b'-' => {
                while i < b.len() && b[i] == b'-' {
                    i += 1;
                }
            }
            _ => return false,
        }
        if i == b.len() {
            return false;
        }
    }
}

/// OCI distribution repository name grammar (R12).
pub fn is_valid_name(name: &str) -> bool {
    name.len() <= 255 && name.split('/').all(is_component)
}

/// `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`
pub fn is_valid_tag(t: &str) -> bool {
    let b = t.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `<algorithm>:<encoded>` with `[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+`
pub fn is_valid_digest(d: &str) -> bool {
    let Some((alg, enc)) = d.split_once(':') else {
        return false;
    };
    let alg_ok = alg
        .split(['+', '.', '_', '-'])
        .all(|p| !p.is_empty() && p.bytes().all(alnum));
    alg_ok
        && !enc.is_empty()
        && enc
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'=' | b'_' | b'-'))
}

pub fn is_valid_reference(r: &str) -> bool {
    is_valid_tag(r) || is_valid_digest(r)
}

/// Only `sha256:[a-f0-9]{64}` is verified and cached (R12).
pub fn is_cacheable_digest(d: &str) -> bool {
    d.len() == 71
        && d.starts_with("sha256:")
        && d[7..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Docker Hub official images: a single-component name lives under `library/` (G4).
pub fn with_library_prefix(registry: &str, name: &str) -> String {
    if registry == "docker.io" && !name.contains('/') {
        format!("library/{name}")
    } else {
        name.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRef {
    pub registry: String,
    pub repository: String,
    /// Tag or digest; `latest` when none is given.
    pub reference: String,
}

fn split_registry(input: &str, s: &str) -> Result<ImageRef, String> {
    let mut registry = "docker.io".to_string();
    let mut rest = s;
    if let Some((first, tail)) = s.split_once('/')
        && !first.is_empty()
        && (first.contains('.') || first.contains(':') || first == "localhost")
    {
        registry = first.to_ascii_lowercase();
        rest = tail;
    }
    let registry = canonical_registry(&registry).to_string();
    let repository = with_library_prefix(&registry, rest);
    if !is_valid_name(&repository) {
        return Err(format!("\"{input}\": not a valid repository name"));
    }
    Ok(ImageRef {
        registry,
        repository,
    })
}

/// Parse an image name the way `docker pull` does, without tag or digest (L1).
pub fn parse_image_ref(input: &str) -> Result<ImageRef, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("image name is empty".into());
    }
    let why = "name the repository only (the cache tracks repositories, not tags)";
    if s.contains('@') {
        return Err(format!("\"{input}\": digests are not accepted, {why}"));
    }
    let last = s.rsplit('/').next().unwrap_or(s);
    if last.contains(':') {
        return Err(format!("\"{input}\": tags are not accepted, {why}"));
    }
    split_registry(input, s)
}

/// Parse `name[:tag]` or `name@sha256:…` for `cache pull` (L7).
pub fn parse_pull_ref(input: &str) -> Result<PullRef, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("image name is empty".into());
    }
    let (name, reference) = if let Some((n, d)) = s.split_once('@') {
        if !is_cacheable_digest(d) {
            return Err(format!("\"{input}\": only sha256 digests are supported"));
        }
        (n, d.to_string())
    } else {
        let slash = s.rfind('/').map_or(0, |i| i + 1);
        match s[slash..].rfind(':') {
            Some(c) => (&s[..slash + c], s[slash + c + 1..].to_string()),
            None => (s, "latest".to_string()),
        }
    };
    if !is_valid_reference(&reference) {
        return Err(format!("\"{input}\": not a valid tag"));
    }
    let r = split_registry(input, name)?;
    Ok(PullRef {
        registry: r.registry,
        repository: r.repository,
        reference,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r12_name_grammar() {
        assert!(is_valid_name("library/alpine"));
        assert!(is_valid_name("a__b/c-d.e/f---g"));
        assert!(!is_valid_name("Alpine"));
        assert!(!is_valid_name("a//b"));
        assert!(!is_valid_name("a_"));
        assert!(!is_valid_name("a___b"));
        assert!(!is_valid_name(""));
        assert!(is_cacheable_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!is_cacheable_digest(&format!("sha256:{}", "A".repeat(64))));
        assert!(is_valid_digest("sha512:abc"));
        assert!(!is_valid_digest("sha256"));
    }

    #[test]
    fn g4_library_prefix_by_component_count() {
        assert_eq!(
            with_library_prefix("docker.io", "libraryfoo"),
            "library/libraryfoo"
        );
        assert_eq!(with_library_prefix("docker.io", "a/b"), "a/b");
        assert_eq!(with_library_prefix("ghcr.io", "a"), "a");
    }

    #[test]
    fn l1_docker_reference_rules() {
        let r = parse_image_ref("debian").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("docker.io", "library/debian")
        );
        let r = parse_image_ref("ghcr.io/linuxserver/nginx").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("ghcr.io", "linuxserver/nginx")
        );
        let r = parse_image_ref("index.docker.io/library/debian").unwrap();
        assert_eq!(r.registry, "docker.io");
        let r = parse_image_ref("localhost/x").unwrap();
        assert_eq!(r.registry, "localhost");
        assert!(parse_image_ref("debian:12").is_err());
        assert!(parse_image_ref("debian@sha256:abc").is_err());
        assert!(parse_image_ref("localhost:5000/x").is_ok());
    }

    #[test]
    fn l7_pull_references() {
        let r = parse_pull_ref("debian:12").unwrap();
        assert_eq!(
            (r.repository.as_str(), r.reference.as_str()),
            ("library/debian", "12")
        );
        let r = parse_pull_ref("localhost:5000/x").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.reference.as_str()),
            ("localhost:5000", "latest")
        );
        let d = format!("sha256:{}", "b".repeat(64));
        assert_eq!(parse_pull_ref(&format!("a/b@{d}")).unwrap().reference, d);
    }
}
