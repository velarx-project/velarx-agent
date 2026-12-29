// SPDX-License-Identifier: Apache-2.0
//! What a sandbox may do: the file the user writes, and the check of one call.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// By digest (`name@sha256:...`), unless `allow_tag` is set.
    pub image: String,
    #[serde(default)]
    pub allow_tag: bool,
    /// Without it an image is refused unless it is verified from its signature
    /// or digest down to each file (velarx's `verity_chain = "require"`).
    #[serde(default)]
    pub allow_unverified: bool,
    #[serde(default = "gvisor")]
    pub wall: Wall,
    /// Where gVisor's `runsc` is, when it is in no directory of the system.
    pub runsc: Option<PathBuf>,
    /// A directory of the host whose files the agent works on, as /workspace: in a
    /// copy, which waits for the user.
    pub workspace: Option<PathBuf>,
    /// The agent changes the directory itself.
    #[serde(default)]
    pub in_place: bool,
    #[serde(default = "memory")]
    pub memory: String,
    #[serde(default = "pids")]
    pub pids: u32,
    #[serde(default, rename = "service")]
    pub services: Vec<Service>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Wall {
    /// The agent talks to gVisor's kernel, not to the host's.
    Gvisor,
    /// gVisor with /dev/kvm.
    GvisorKvm,
    /// A plain container: it shares the host's kernel.
    Container,
}

fn gvisor() -> Wall {
    Wall::Gvisor
}
/// Whether `text` is a size as systemd takes it: a number, and K, M, G, T, or % up to
/// 100.
/// (It takes `infinity` too, which is no limit.)
pub fn is_size(text: &str) -> bool {
    let n = text.strip_suffix(|c: char| "KMGTkmgt%".contains(c));
    let n = n.unwrap_or(text);
    n.starts_with(|c: char| c.is_ascii_digit())
        && n.chars().all(|c| c.is_ascii_digit() || c == '.')
        && (n.parse::<f64>()).is_ok_and(|n| n > 0.0 && (n <= 100.0 || !text.ends_with('%')))
}

fn memory() -> String {
    "1g".into()
}
fn pids() -> u32 {
    512
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    /// `https://host[:port]`; plain http only to this machine.
    pub upstream: String,
    pub secret_file: Option<PathBuf>,
    #[serde(default = "authorization")]
    pub secret_header: String,
    #[serde(default = "bearer")]
    pub secret_prefix: String,
    /// Request headers that pass besides the few every service gets.
    #[serde(default)]
    pub headers: Vec<String>,
    /// A Python package index: pip uses it, and its links to other services of
    /// this policy become links to their addresses in the sandbox.
    #[serde(default)]
    pub python_index: bool,
    /// How many seconds the answer to a call may take to begin.
    #[serde(default = "timeout")]
    pub timeout: u64,
    /// `METHOD /path`: `*` is one segment, a last `**` is the rest, and a
    /// trailing `?` lets a query through.
    pub allow: Vec<String>,
    /// The branches a `git push` may change at once, written as the paths of
    /// rules are (`agent/**`). A push that changes anything else waits for the
    /// user.
    #[serde(default)]
    pub push: Vec<String>,
}

fn authorization() -> String {
    "authorization".into()
}
fn timeout() -> u64 {
    300
}
fn bearer() -> String {
    "Bearer ".into()
}

/// Where a sandbox reaches its services: `LOCAL/NAME/path`.
pub const LOCAL: &str = "http://127.0.0.1:8080";

impl Service {
    /// The address of this service in the sandbox, with a slash at its end.
    pub fn local(&self) -> String {
        format!("{LOCAL}/{}/", self.name)
    }

    pub fn check(&self) -> Result<(), String> {
        let bad = |why: &str| Err(format!("service {}: {why}", self.name));
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if self.name.is_empty() || !self.name.chars().all(plain) {
            return bad("the name must be letters, digits, - or _");
        }
        let (local, host) = match (
            self.upstream.strip_prefix("https://"),
            self.upstream.strip_prefix("http://"),
        ) {
            (Some(h), _) => (true, h),
            (_, Some(h)) => (h == "127.0.0.1" || h.starts_with("127.0.0.1:"), h),
            _ => return bad("the upstream must be https://host"),
        };
        if !local {
            return bad("plain http is for 127.0.0.1 only");
        }
        if host.is_empty() || host.contains(['/', '@', '?', '#']) {
            return bad("the upstream is a host, with no path");
        }
        for rule in &self.allow {
            match rule.split_once(' ') {
                Some((m, p)) if m.chars().all(|c| c.is_ascii_uppercase()) && can_match(p) => {}
                _ => return bad(&format!("not a rule: {rule:?}")),
            }
        }
        for branch in &self.push {
            if branch.contains('?')
                || branch.split('/').any(str::is_empty)
                || !can_match(&format!("/{branch}"))
            {
                return bad(&format!("not a branch: {branch:?}"));
            }
        }
        Ok(())
    }

    /// Whether the ref `name` is a branch that a push may change at once.
    pub fn pushes_to(&self, name: &str) -> bool {
        name.strip_prefix("refs/heads").is_some_and(|branch| {
            plain_path(branch) && (self.push.iter()).any(|p| matches(&format!("/{p}"), branch))
        })
    }

    /// Whether a rule allows the call. A path that two programs could read in
    /// two ways is refused, not cleaned up.
    pub fn allows(&self, method: &str, path: &str, query: bool) -> bool {
        plain_path(path)
            && self.allow.iter().any(|rule| {
                let Some((m, pattern)) = rule.split_once(' ') else {
                    return false;
                };
                let (pattern, takes_query) = match pattern.strip_suffix('?') {
                    Some(p) => (p, true),
                    None => (pattern, false),
                };
                m == method && (takes_query || !query) && matches(pattern, path)
            })
    }
}

/// A policy, and after a NUL a method, a path and a ref: what passes can be read in one
/// way only.
#[cfg(any(test, feature = "fuzzing"))]
pub fn fuzz(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0');
    let mut next = || parts.next().unwrap_or("");
    let (policy, method, path, name) = (next(), next(), next(), next());
    let Ok(policy) = toml::from_str::<Policy>(policy) else {
        return;
    };
    for service in policy.services.iter().filter(|s| s.check().is_ok()) {
        let odd = |s: &str| {
            s.contains(['%', '\\', '?', '#', ' ']) || s.split('/').any(|p| p == ".." || p == ".")
        };
        if service.allows(method, path, false) {
            assert!(path.starts_with('/') && !path.contains("//") && !odd(path));
            assert!(service
                .allow
                .iter()
                .any(|r| r.starts_with(&format!("{method} "))));
        }
        if service.pushes_to(name) {
            assert!(name.starts_with("refs/heads/") && !odd(name) && !service.push.is_empty());
        }
    }
}

fn plain_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~:@!$&'()+,=".contains(&b))
        // (one slash at the end is part of a name; two in a row are not)
        && !path.contains("//")
        && path.split('/').all(|s| s != "." && s != "..")
}

/// Whether there is a path that the pattern of a rule matches.
fn can_match(pattern: &str) -> bool {
    let pattern = pattern.strip_suffix('?').unwrap_or(pattern);
    let start = (pattern.strip_suffix("/**"))
        .or_else(|| pattern.strip_suffix('/'))
        .unwrap_or(pattern);
    let some: Vec<_> = start
        .split('/')
        .map(|s| if s == "*" { "x" } else { s })
        .collect();
    pattern.starts_with('/') && plain_path(&format!("{}/x", some.join("/")))
}

fn matches(pattern: &str, path: &str) -> bool {
    let mut path = path[1..].split('/');
    let mut pattern = pattern[1..].split('/').peekable();
    while let Some(want) = pattern.next() {
        match (want, path.next()) {
            ("**", Some(_)) if pattern.peek().is_none() => return true,
            ("*", Some(s)) if !s.is_empty() => {}
            (want, Some(s)) if want == s => {}
            _ => return false,
        }
    }
    path.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_examples_are_policies() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
        let mut n = 0;
        for file in std::fs::read_dir(dir).unwrap() {
            let file = file.unwrap().path();
            let text = std::fs::read_to_string(&file).unwrap();
            if let Err(e) = toml::from_str::<Policy>(&text) {
                panic!("{}: {e}", file.display());
            }
            n += 1;
        }
        assert!(n > 0);
    }

    #[test]
    fn a_limit_is_a_size() {
        for good in ["1g", "256M", "1073741824", "1.5G", "50%", "100%"] {
            assert!(is_size(good), "{good}");
        }
        for bad in [
            "", "200%", "infinity", "0", "g", "1 g", "1gb", "-1g", "1e3", "1g\n", "NaN",
        ] {
            assert!(!is_size(bad), "{bad}");
        }
    }

    fn service(upstream: &str, allow: &[&str]) -> Service {
        Service {
            name: "git".into(),
            upstream: upstream.into(),
            secret_file: None,
            secret_header: authorization(),
            secret_prefix: bearer(),
            headers: vec![],
            python_index: false,
            timeout: timeout(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            push: vec![],
        }
    }

    #[test]
    fn only_the_calls_of_the_rules_pass() {
        let s = service(
            "https://h",
            &[
                "GET /repos/me/app/issues/*",
                "POST /repos/me/app/pulls",
                "GET /files/**",
                "GET /search?",
            ],
        );
        for (m, p, q, want) in [
            ("GET", "/repos/me/app/issues/7", false, true),
            ("GET", "/repos/me/app/issues/7", true, false),
            ("GET", "/repos/me/app/issues", false, false),
            ("GET", "/repos/me/app/issues/", false, false),
            ("GET", "/repos/me/app/issues/7/comments", false, false),
            ("DELETE", "/repos/me/app/issues/7", false, false),
            ("get", "/repos/me/app/issues/7", false, false),
            ("POST", "/repos/me/app/pulls", false, true),
            ("GET", "/files/a/b/c", false, true),
            ("GET", "/files/a/../../user", false, false),
            ("GET", "/files/%2e%2e/user", false, false),
            ("GET", "/files//user", false, false),
            ("GET", "/files/a//", false, false),
            ("GET", "/files/a/", false, true),
            ("GET", "/files/a;b", false, false),
            ("GET", "/files/a\\b", false, false),
            ("GET", "/search", true, true),
            ("GET", "/", false, false),
        ] {
            assert_eq!(s.allows(m, p, q), want, "{m} {p} query={q}");
        }
    }

    #[test]
    fn an_upstream_is_one_https_host() {
        for (url, ok) in [
            ("https://api.github.com", true),
            ("http://127.0.0.1:9000", true),
            ("http://127.0.0.1.evil.com", false),
            ("http://example.com", false),
            ("https://a@b", false),
            ("https://a/b", false),
            ("ftp://a", false),
        ] {
            assert_eq!(service(url, &["GET /"]).check().is_ok(), ok, "{url}");
        }
        assert!(service("https://a", &["GET"]).check().is_err());
    }

    #[test]
    fn a_rule_that_matches_nothing_is_refused() {
        for (rule, ok) in [
            ("GET /", true),
            ("GET /**", true),
            ("GET /a/*/b", true),
            ("GET /a/**?", true),
            ("GET /a/", true),
            ("GET /a/*.json", false),
            ("GET /a/**/b", false),
            ("GET /a//b", false),
            ("GET /a//", false),
            ("GET /a//**", false),
            ("GET /a/../b", false),
            ("GET /a?b=1", false),
            ("GET a", false),
        ] {
            assert_eq!(service("https://a", &[rule]).check().is_ok(), ok, "{rule}");
        }
        for (branch, ok) in [
            ("agent/**", true),
            ("a", true),
            ("", false),
            ("a?", false),
            ("a*", false),
        ] {
            let mut s = service("https://a", &[]);
            s.push = vec![branch.into()];
            assert_eq!(s.check().is_ok(), ok, "{branch}");
        }
    }
}
