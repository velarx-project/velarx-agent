// SPDX-License-Identifier: Apache-2.0
//! The signed record of a run: what it started from, what it was allowed, each
//! call it made, and each file that is new or changed at its end. A file that
//! was made and deleted during the run is not in it.
use crate::policy::{Policy, Wall};
use crate::tree::{self, changes, Tree};
use crate::Res;
use openssl::pkey::{PKey, Private};
use openssl::sign::{Signer, Verifier};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub struct Facts<'a> {
    pub id: &'a str,
    pub policy: &'a Policy,
    pub policy_text: &'a str,
    pub command: &'a [String],
    pub started: u64,
    pub code: i32,
    pub inspect: &'a [u8],
    pub calls: &'a Path,
    pub before: Option<Tree>,
    pub after: Option<&'a Tree>,
}

pub fn random_id() -> Res<String> {
    let mut b = [0u8; 8];
    openssl::rand::rand_bytes(&mut b).map_err(|e| e.to_string())?;
    Ok(hex::encode(b))
}

/// The calls, each with what became of it.
fn calls(log: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut places = BTreeMap::new();
    for line in log.lines() {
        let line: Value =
            serde_json::from_str(line).unwrap_or_else(|_| json!({"unreadable": line}));
        let of = (line["end"].as_u64())
            .and_then(|n| places.get(&n))
            .and_then(|at: &usize| out.get_mut(*at));
        match of {
            Some(call) => {
                for (from, to) in [("is", "status"), ("push", "push"), ("held", "held")] {
                    if let Some(what) = line.get(from) {
                        call[to] = what.clone();
                    }
                }
            }
            None => {
                let mut call = line;
                if let Some(n) = call["call"].as_u64() {
                    places.insert(n, out.len());
                    call["status"] = match call["allowed"] == false {
                        true => json!("refused"),
                        false => json!("may have been sent, no answer seen"),
                    };
                }
                out.push(call);
            }
        }
    }
    out
}

/// The refs of the pushes that a service took (it may still have refused a ref), and
/// of those that it may have taken: its answer does not say.
pub fn pushed(log: &Path) -> std::io::Result<[Vec<String>; 2]> {
    let log = std::fs::read(log)?;
    let calls = calls(&String::from_utf8_lossy(&log));
    let refs = |wanted: fn(u64) -> bool| {
        let refs: BTreeSet<_> = (calls.iter())
            .filter(|call| call.get("held").is_none())
            .filter(|call| wanted(call["status"].as_u64().unwrap_or(0)))
            .filter_map(|call| call["push"].as_array())
            .flatten()
            .filter_map(|change| change["ref"].as_str().map(String::from))
            .collect();
        refs.into_iter().collect()
    };
    Ok([
        refs(|status| (200..300).contains(&status)),
        refs(|status| !(200..300).contains(&status) && !(400..500).contains(&status)),
    ])
}

fn home(var: &str, default: &str) -> Res<PathBuf> {
    // (one that is not a full path does not count)
    let set = std::env::var_os(var).map(PathBuf::from);
    let dir = match set.filter(|d| d.is_absolute()) {
        Some(d) => d,
        None => Path::new(&std::env::var_os("HOME").ok_or("HOME is not set")?).join(default),
    }
    .join("velarx-agent");
    crate::private_dir(&dir)?;
    Ok(dir)
}

/// Where the key is.
pub fn key_dir() -> Res<PathBuf> {
    home("XDG_CONFIG_HOME", ".config")
}

/// Where the receipts are.
pub fn receipts_dir() -> Res<PathBuf> {
    home("XDG_STATE_HOME", ".local/state")
}

/// This user's key, made if there is none and `make` says so.
fn key(make: bool) -> Res<PKey<Private>> {
    let file = key_dir()?.join("key.pem");
    if make && !file.exists() {
        let new = PKey::generate_ed25519()
            .and_then(|key| key.private_key_to_pem_pkcs8())
            .map_err(|e| format!("no key can be made: {e}"))?;
        // (complete under another name first: two first runs keep one key)
        let part = file.with_extension(random_id()?);
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&part)
            .and_then(|mut f| {
                f.write_all(&new)?;
                f.sync_all()
            })
            .map_err(|e| e.to_string())?;
        let linked = std::fs::hard_link(&part, &file);
        let _ = std::fs::remove_file(&part);
        match linked {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            linked => linked,
        }
        .and_then(|()| std::fs::File::open(key_dir().map_err(std::io::Error::other)?)?.sync_all())
        .map_err(|e| format!("{}: {e}", file.display()))?;
    }
    let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    PKey::private_key_from_pem(&bytes).map_err(|e| format!("{}: {e}", file.display()))
}

fn sign(key: &PKey<Private>, body: &[u8]) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    Signer::new_without_digest(key)?.sign_oneshot_to_vec(body)
}

fn signed(
    key: &PKey<Private>,
    body: &[u8],
    signature: &[u8],
) -> Result<bool, openssl::error::ErrorStack> {
    Verifier::new_without_digest(key)?.verify_oneshot(signature, body)
}

/// What a container can write to besides its layer and its workspace: memory
/// (/dev/shm), and files that velarx makes for it.
const UNSEEN: [&str; 5] = [
    "/dev",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/run/.containerenv",
];

pub fn write(f: &Facts) -> Res<PathBuf> {
    let info: Value = match serde_json::from_slice(f.inspect) {
        Ok(info) => info,
        // (velarx's own errors: any other code is one of the command)
        Err(_) if f.code == 125 => {
            return Err("the sandbox may not have started".into());
        }
        Err(_) => Value::Null,
    };
    let info = if info.is_array() { &info[0] } else { &info };
    let find = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| info.pointer(n).and_then(Value::as_str))
    };
    let upper = find(&["/paths/graph_data/UpperDir", "/GraphDriver/Data/UpperDir"]);
    let files = match upper {
        Some(dir) => {
            let mut files = tree::layer(Path::new(dir));
            // (gVisor has an empty /tmp of its own, in memory)
            let tmp = (f.policy.wall != Wall::Container).then_some("/tmp");
            for name in UNSEEN.into_iter().chain(tmp) {
                files.insert(
                    name.into(),
                    "NOT RECORDED: not in the container's layer".into(),
                );
            }
            json!(files)
        }
        None => json!("unknown: velarx did not say where the container's layer is"),
    };
    let workspace = match (&f.before, f.after) {
        (Some(before), Some(after)) => json!(changes(before, after)),
        _ => Value::Null,
    };
    let log = std::fs::read(f.calls).map_err(|e| format!("the record of the calls: {e}"))?;
    let calls = calls(&String::from_utf8_lossy(&log));
    let body = json!({
        "id": f.id,
        "image": f.policy.image,
        "image_digest": find(&["/image_digest", "/ImageDigest"]),
        "verified_start": !f.policy.allow_unverified,
        "wall": f.policy.wall,
        "runtime": find(&["/oci_runtime", "/OCIRuntime"]),
        "policy_sha256": hex::encode(Sha256::digest(f.policy_text)),
        "command": f.command,
        "started": f.started,
        "ended": crate::now(),
        "exit_code": f.code,
        "calls": calls,
        "files": files,
        "workspace": workspace,
        "in_place": f.policy.in_place,
    })
    .to_string();
    let key = key(true)?;
    let text = json!({
        "body": body,
        "key": hex::encode(key.raw_public_key().map_err(|e| e.to_string())?),
        "signature": hex::encode(sign(&key, body.as_bytes()).map_err(|e| e.to_string())?),
    });
    let file = receipts_dir()?.join(format!("{}.json", f.id));
    crate::files::write_whole(&file, format!("{text}\n").as_bytes())
        .map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(file)
}

/// The body of a receipt this user's key signed.
pub fn verify(file: &Path) -> Res<String> {
    let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let field = |n: &str| v[n].as_str().ok_or(format!("no {n} in the receipt"));
    let signature = hex::decode(field("signature")?).map_err(|e| format!("the signature: {e}"))?;
    let key = key(false)?;
    if !signed(&key, field("body")?.as_bytes(), &signature).unwrap_or(false) {
        return Err("NOT VALID: changed, or not signed by this machine's key".into());
    }
    Ok(field("body")?.to_string())
}

/// How the agent of the run `id` ended, for the user.
pub fn ended(id: &str) -> Res<String> {
    let file = receipts_dir()?.join(format!("{id}.json"));
    if !file.exists() {
        return Ok("no receipt: how the agent ended is not known".into());
    }
    let body = match verify(&file) {
        Ok(body) => body,
        Err(e) => return Ok(format!("the receipt: {e}")),
    };
    let body: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    Ok(match body["exit_code"].as_i64() {
        Some(0) => "the agent ended with exit code 0".into(),
        Some(code) => format!("the agent FAILED: exit code {code}"),
        None => "the receipt has no exit code".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_with_no_answer_stays_in_the_record() {
        let got = calls("{\"call\":1}\n{\"call\":2}\n{\"end\":2,\"is\":200}\n{\"full\":true}\n");
        assert_eq!(got.len(), 3);
        assert_eq!(got[0]["status"], "may have been sent, no answer seen");
        assert_eq!(got[1]["status"], 200);
        let got = calls("{\"call\":1,\"allowed\":false}\n");
        assert_eq!(got[0]["status"], "refused");
    }

    #[test]
    fn a_push_is_in_the_record_with_what_it_changes() {
        let got = calls(
            "{\"call\":1}\n{\"end\":1,\"push\":[7],\"held\":\"x\"}\n{\"end\":1,\"is\":200}\n",
        );
        let want = json!({"call": 1, "push": [7], "held": "x", "status": 200});
        assert_eq!(got, [want]);
    }

    #[test]
    fn a_push_was_sent_only_when_the_service_says_so() {
        let log = tempfile::NamedTempFile::new().unwrap();
        for (end, sent, unknown) in [
            ("{\"end\":1,\"is\":200}\n", 1, 0),
            ("{\"end\":1,\"is\":403}\n", 0, 0),
            ("{\"end\":1,\"is\":502}\n", 0, 1),
            ("", 0, 1),
        ] {
            let push = "{\"call\":1}\n{\"end\":1,\"push\":[{\"ref\":\"a\"}]}\n";
            std::fs::write(log.path(), format!("{push}{end}")).unwrap();
            assert_eq!(
                pushed(log.path()).unwrap().map(|refs| refs.len()),
                [sent, unknown],
                "{end}"
            );
        }
    }

    #[test]
    fn an_answer_is_of_the_call_with_its_number() {
        let got = calls("{\"call\":1}\n{\"ca\n{\"call\":2}\n{\"end\":2,\"is\":200}\n{\"end\":0}\n");
        assert_eq!(got.len(), 4);
        assert_eq!(got[2]["status"], 200);
        assert!(got[1].get("status").is_none());
    }

    #[test]
    fn a_changed_body_is_not_signed() {
        let key = PKey::generate_ed25519().unwrap();
        let signature = sign(&key, b"body").unwrap();
        assert!(signed(&key, b"body", &signature).unwrap());
        assert!(!signed(&key, b"bodY", &signature).unwrap_or(false));
    }
}
