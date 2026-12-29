// SPDX-License-Identifier: Apache-2.0
//! What a `git push` changes, and the pushes that wait for the user: each is
//! kept as it was sent, without the secret, until `keep` or `discard`.
use crate::broker::{self, Body, Failure};
use crate::policy::Service;
use crate::{compare, files, receipt, Res};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame, Incoming, SizeHint};
use hyper::header::HeaderMap;
use hyper::Request;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// The longest list of refs of one push.
const LIST: usize = 64 << 10;
/// What the held pushes of one run may take of the disk.
const HELD: usize = 256 << 20;
/// What each of them counts at least.
const EACH: usize = 4 << 10;

/// The words git sends with the list, and those that have a value. A server
/// takes a word with a value for the same word without, so no other form passes.
const WORDS: [&str; 7] = [
    "report-status",
    "report-status-v2",
    "side-band-64k",
    "push-options",
    "quiet",
    "atomic",
    "delete-refs",
];
const VALUES: [&str; 3] = ["agent", "object-format", "session-id"];

/// One ref that a push changes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Change {
    #[serde(rename = "ref")]
    pub name: String,
    pub old: String,
    pub new: String,
}

impl Change {
    fn deletes(&self) -> bool {
        self.new.bytes().all(|b| b == b'0')
    }
}

/// The list at the start of a push, read as it comes.
#[derive(Default)]
pub struct List {
    pub changes: Vec<Change>,
    capabilities: Vec<String>,
    /// What else the push asks of the server.
    options: Vec<String>,
    /// All refs are read, and options follow.
    listed: bool,
    /// All that came so far, also what is after the list.
    read: Vec<u8>,
    at: usize,
}

/// The content of the pkt-line at the start of `data` (empty: a flush) and its
/// length, or none when it is not all there.
fn line(data: &[u8]) -> Result<Option<(&[u8], usize)>, &'static str> {
    let Some(size) = data.get(..4) else {
        return Ok(None);
    };
    let size = std::str::from_utf8(size)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|s| usize::from_str_radix(s, 16).ok());
    match size {
        Some(0) => Ok(Some((&[], 4))),
        Some(n) if n > 4 => Ok(data.get(4..n).map(|content| (content, n))),
        _ => Err("not a push that can be read"),
    }
}

fn change(text: &str) -> Option<Change> {
    let mut words = text.splitn(3, ' ');
    let id = |s: &str| {
        [40, 64].contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let (old, new, name) = (words.next()?, words.next()?, words.next()?);
    (id(old) && id(new) && old.len() == new.len())
        .then_some(())
        .filter(|()| !name.is_empty() && !name.contains(|c: char| c.is_control() || c == ' '))?;
    Some(Change {
        name: name.into(),
        old: old.into(),
        new: new.into(),
    })
}

impl List {
    /// Take the next part of the push: whether the list is complete.
    fn more(&mut self, data: &[u8]) -> Result<bool, &'static str> {
        const UNREADABLE: &str = "not a push that can be read";
        self.read.extend_from_slice(data);
        while let Some((content, size)) = line(&self.read[self.at..])? {
            if self.at + size > LIST {
                return Err("the push has too many refs");
            }
            self.at += size;
            if size == 4 && (self.listed || !self.can("push-options")) {
                return Ok(true);
            }
            if size == 4 {
                self.listed = true;
                continue;
            }
            let text = std::str::from_utf8(content).map_err(|_| UNREADABLE)?;
            let text = text.strip_suffix('\n').unwrap_or(text);
            if self.listed {
                self.options.push(text.into());
                continue;
            }
            if let Some(id) = text.strip_prefix("shallow ") {
                if !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(UNREADABLE);
                }
                continue;
            }
            let text = match text.split_once('\0') {
                Some((text, words)) if self.changes.is_empty() => {
                    let known = |w: &str| match w.split_once('=') {
                        Some((name, _)) => VALUES.contains(&name),
                        None => WORDS.contains(&w),
                    };
                    self.capabilities = words.split_whitespace().map(String::from).collect();
                    // (what else could separate two words, or end the list, to a server)
                    let plain = words.bytes().all(|b| b == b' ' || b.is_ascii_graphic());
                    if !plain || !self.capabilities.iter().all(|w| known(w)) {
                        return Err("the push asks for something that is not known");
                    }
                    text
                }
                Some(_) => return Err(UNREADABLE),
                None => text,
            };
            self.changes.push(change(text).ok_or(UNREADABLE)?);
        }
        if self.read.len() - self.at > LIST {
            return Err("the push has too many refs");
        }
        Ok(false)
    }

    pub async fn read(body: &mut Incoming) -> Result<Self, &'static str> {
        let mut list = Self::default();
        loop {
            let data = match body.frame().await {
                Some(Ok(frame)) => frame.into_data().unwrap_or_default(),
                _ => return Err("the push ends before its list of refs does"),
            };
            if list.more(&data)? {
                return Ok(list);
            }
        }
    }

    fn can(&self, word: &str) -> bool {
        self.capabilities.iter().any(|c| c == word)
    }

    /// Whether it changes nothing but branches the agent may push to. (An option
    /// of a push can ask the server for more, as a merge.)
    pub fn passes(&self, service: &Service) -> bool {
        !self.can("push-options") && self.changes.iter().all(|c| service.pushes_to(&c.name))
    }

    /// What git reads as: the refs were not changed, and why.
    fn answer(&self) -> Option<Vec<u8>> {
        if !self.can("report-status") && !self.can("report-status-v2") {
            return None;
        }
        let packet = |content: &[u8]| {
            let mut line = format!("{:04x}", content.len() + 4).into_bytes();
            line.extend_from_slice(content);
            line
        };
        let mut report = packet(b"unpack ok\n");
        for c in &self.changes {
            report.extend(packet(format!("ng {} {WAITS}\n", c.name).as_bytes()));
        }
        report.extend(b"0000");
        if !self.can("side-band-64k") {
            return Some(report);
        }
        let band = |number: u8, content: &[u8]| {
            let mut data = vec![number];
            data.extend_from_slice(content);
            packet(&data)
        };
        let mut out = band(2, format!("velarx-agent: {TOLD}\n").as_bytes());
        for part in report.chunks(32 << 10) {
            out.extend(band(1, part));
        }
        out.extend(b"0000");
        Some(out)
    }
}

const WAITS: &str = "waiting for the user";
const TOLD: &str = "this push is saved and waits for the user. Do not push it again; go on.";

/// A body of which the start was read already.
pub struct Resumed {
    start: Option<Bytes>,
    rest: Incoming,
}

impl Resumed {
    pub fn new(list: List, rest: Incoming) -> Self {
        Self {
            start: Some(list.read.into()),
            rest,
        }
    }
}

impl hyper::body::Body for Resumed {
    type Data = Bytes;
    type Error = Failure;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failure>>> {
        if let Some(start) = self.start.take() {
            return Poll::Ready(Some(Ok(Frame::data(start))));
        }
        (Pin::new(&mut self.rest).poll_frame(cx)).map(|f| f.map(|f| f.map_err(Failure::from)))
    }

    fn is_end_stream(&self) -> bool {
        self.start.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let start = self.start.as_ref().map_or(0, |s| s.len() as u64);
        let rest = self.rest.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(rest.lower() + start);
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper + start);
        }
        hint
    }
}

/// A push that waits, beside its body.
#[derive(Serialize, Deserialize)]
struct Waiting {
    service: Service,
    uri: String,
    headers: Vec<(String, String)>,
    changes: Vec<Change>,
    options: Vec<String>,
    side_band: bool,
    sha256: String,
}

/// Where a push goes when it is sent.
pub struct Target<'a> {
    pub service: &'a Service,
    pub uri: &'a str,
    pub headers: &'a HeaderMap,
}

/// Where the pushes of one run wait.
pub struct Shelf {
    dir: PathBuf,
    used: Arc<AtomicUsize>,
}

/// (removed again unless all of it is there)
struct Part(PathBuf);
impl Drop for Part {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What a push takes of the room, given back unless it is saved.
struct Room {
    used: Arc<AtomicUsize>,
    size: usize,
}

impl Room {
    fn take(&mut self, size: usize) -> Result<(), &'static str> {
        self.size += size;
        if self.used.fetch_add(size, Ordering::Relaxed) + size > HELD {
            return Err("the pushes that wait take too much room");
        }
        Ok(())
    }

    /// What it was taken for is saved.
    fn stays(mut self) {
        self.size = 0;
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.used.fetch_sub(self.size, Ordering::Relaxed);
    }
}

fn new_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

impl Shelf {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            used: Arc::default(),
        }
    }

    /// Save a push as number `call`, once `record` has its hash: the answer.
    /// (The disk can be slow, and all runs have one broker.)
    pub async fn hold(
        &self,
        call: u64,
        list: &List,
        rest: &mut Incoming,
        to: Target<'_>,
        record: impl FnOnce(&str) -> bool,
    ) -> Result<Vec<u8>, &'static str> {
        const FAILED: &str = "the push cannot be saved";
        let answer = (list.answer()).ok_or("the push waits for no answer: it cannot be held")?;
        let mut room = Room {
            used: self.used.clone(),
            size: 0,
        };
        room.take(list.read.len())?;
        let mut hash = Sha256::new_with_prefix(&list.read);
        let (dir, start) = (self.dir.clone(), list.read.clone());
        let begun = broker::blocking(move || {
            let part = Part(dir.join(format!("{call}.part")));
            let new = || {
                crate::private_dir(&dir).map_err(std::io::Error::other)?;
                new_file(&part.0)
            };
            // (`keep` and `discard` remove the directory with the last push)
            let mut file = new().or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => new(),
                _ => Err(e),
            })?;
            file.write_all(&start)?;
            Ok((part, file))
        });
        let (part, mut file) = begun.await.map_err(|_| FAILED)?;
        while let Some(frame) = rest.frame().await {
            let frame = frame.map_err(|_| "the push is not complete")?;
            let data = frame.into_data().unwrap_or_default();
            room.take(data.len())?;
            hash.update(&data);
            let written = broker::blocking(move || file.write_all(&data).map(|()| file));
            file = written.await.map_err(|_| FAILED)?;
        }
        let sha256 = hex::encode(hash.finalize());
        let waiting = Waiting {
            service: to.service.clone(),
            uri: to.uri.into(),
            headers: (to.headers.iter())
                .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.into())))
                .collect(),
            changes: list.changes.clone(),
            options: list.options.clone(),
            side_band: list.can("side-band-64k"),
            sha256,
        };
        let text = serde_json::to_vec(&waiting).map_err(|_| FAILED)?;
        room.take(EACH.max(text.len()))?;
        let about = Part(self.dir.join(format!("{call}.about")));
        let path = about.0.clone();
        let synced = broker::blocking(move || {
            let mut f = new_file(&path)?;
            f.write_all(&text)?;
            f.sync_all()?;
            file.sync_all()
        });
        synced.await.map_err(|_| FAILED)?;
        if !record(&waiting.sha256) {
            return Err("the record cannot be written, or is full");
        }
        let dir = self.dir.clone();
        let saved = broker::blocking(move || {
            let (push, json) = (format!("{call}.push"), format!("{call}.json"));
            let (push, json) = (dir.join(push), dir.join(json));
            let all = || -> std::io::Result<()> {
                std::fs::rename(&part.0, &push)?;
                // (last: a push is there when this file is)
                std::fs::rename(&about.0, &json)?;
                for dir in [Some(dir.as_path()), dir.parent()].into_iter().flatten() {
                    std::fs::File::open(dir)?.sync_all()?;
                }
                Ok(())
            };
            all().inspect_err(|_| {
                for file in [&json, &push] {
                    let _ = std::fs::remove_file(file);
                }
            })?;
            // (also when the agent does not wait for the answer)
            room.stays();
            Ok(())
        });
        saved.await.map_err(|_| FAILED)?;
        Ok(answer)
    }
}

/// Where the pushes of the run `id` wait.
pub fn shelf(id: &str) -> Res<PathBuf> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{id:?} is not the ID of a run"));
    }
    Ok(receipt::receipts_dir()?.join(format!("{id}.held")))
}

/// Whether pushes of the run `id` wait.
pub fn waits(id: &str) -> Res<bool> {
    Ok(count(id)? > 0)
}

/// The lock of the one who sends or removes the pushes that `name` names.
fn lock(name: &str) -> Res<Option<std::fs::File>> {
    files::lock(&shelf(name.split('/').next().unwrap_or(name))?)
}

/// The pushes of one run, or one of them, as the user names them: `ID` or `ID/N`.
fn named(name: &str) -> Res<Vec<(PathBuf, Waiting)>> {
    let (id, one) = match name.split_once('/') {
        Some((id, number)) => (id, Some(format!("{number}.json"))),
        None => (name, None),
    };
    let mut pushes = waiting(&shelf(id)?)?;
    if let Some(one) = &one {
        pushes.retain(|(path, _)| path.file_name().is_some_and(|n| n == one.as_str()));
    }
    if pushes.is_empty() {
        return Err(format!("nothing of the run {name} waits"));
    }
    Ok(pushes)
}

/// Remove a push that waits, and the directory with the last one.
fn remove(about: &Path) -> std::io::Result<()> {
    std::fs::remove_file(about)?;
    std::fs::remove_file(about.with_extension("push"))?;
    let _ = about.parent().map(std::fs::remove_dir);
    Ok(())
}

/// The pushes that wait in `dir`, in the order they were made.
fn waiting(dir: &Path) -> Res<Vec<(PathBuf, Waiting)>> {
    let err = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(|e| err(&e))?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| err(&e))?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let Some(number) = name.strip_suffix(".json") else {
            continue;
        };
        let number: u64 = number.parse().map_err(|e| err(&e))?;
        let text = std::fs::read(&path).map_err(|e| err(&e))?;
        let push = serde_json::from_slice(&text).map_err(|e| err(&e))?;
        found.push((number, (path, push)));
    }
    found.sort_by_key(|(number, _)| *number);
    Ok(found.into_iter().map(|(_, push)| push).collect())
}

/// (a name in it is the agent's: nothing in it may reach the terminal as it is)
fn told(push: &Waiting) -> String {
    let refs: Vec<_> = push
        .changes
        .iter()
        .map(|c| match c.deletes() {
            true => format!("{:?} deleted", c.name),
            false => format!("{:?} to {}", c.name, c.new),
        })
        .collect();
    let options = match push.options.is_empty() {
        true => String::new(),
        false => format!(", with the options {:?}", push.options),
    };
    format!("{:?}: {}{options}", push.uri, refs.join(", "))
}

/// Where the pack of a saved push begins.
fn pack_at(body: &Path) -> Res<u64> {
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", body.display());
    let mut start = Vec::new();
    std::fs::File::open(body)
        .and_then(|f| f.take(2 * LIST as u64).read_to_end(&mut start))
        .map_err(|e| bad(&e))?;
    let mut list = List::default();
    match list.more(&start) {
        Ok(true) => Ok(list.at as u64),
        Ok(false) => Err(bad(&"it has no end of its list")),
        Err(e) => Err(bad(&e)),
    }
}

/// Whether the files of each commit of a push are those of the copy of its run,
/// which are all that the user can have tried: a line for each.
fn compared(id: &str, about: &Path, push: &Waiting) -> String {
    let commits: Vec<_> = push.changes.iter().filter(|c| !c.deletes()).collect();
    let found = files::copy_of(id).and_then(|copy| {
        let (Some((_lock, home, workspace)), false) = (copy, commits.is_empty()) else {
            return Ok(BTreeMap::new());
        };
        let body = about.with_extension("push");
        let pushed = compare::Pushed {
            push: &body,
            at: pack_at(&body)?,
            workspace: &workspace,
            copy: &files::tree_of(&home),
            home: &home,
        };
        let ids: Vec<_> = commits.iter().map(|c| c.new.as_str()).collect();
        pushed.differing(&ids)
    });
    match found {
        Err(e) => format!("    not compared with the files that wait: {e}\n"),
        Ok(found) => (commits.iter())
            .filter_map(|c| Some((c, found.get(c.new.as_str())?)))
            .map(|(c, names)| match names.len() {
                0 => format!("    {:?}: the same files as those that wait\n", c.name),
                n => format!(
                    "    {:?}: NOT the files that wait: {}{}\n",
                    c.name,
                    (names.iter().take(5).map(|n| format!("{n:?}")))
                        .collect::<Vec<_>>()
                        .join(", "),
                    if n > 5 {
                        format!(" and {} more", n - 5)
                    } else {
                        String::new()
                    }
                ),
            })
            .collect(),
    }
}

/// What `keep` says before it brings the files: with them goes what is compared.
pub fn told_before(name: &str) -> Res<String> {
    let id = name.split('/').next().unwrap_or(name);
    if name.ends_with("/files") || !waits(id)? {
        return Ok(String::new());
    }
    let pushes = named(name)?;
    Ok((pushes.iter())
        .map(|(about, push)| format!("{}\n{}", told(push), compared(id, about, push)))
        .collect())
}

/// How many pushes of the run `id` wait.
pub fn count(id: &str) -> Res<usize> {
    Ok(waiting(&shelf(id)?)?.len())
}

/// The pushes that wait, of all runs or of the one `only`.
pub fn list(only: Option<&str>) -> Res<String> {
    let mut out = String::new();
    let dir = receipt::receipts_dir()?;
    let mut ids: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_suffix(".held").map(String::from))
        .filter(|id| only.is_none_or(|only| only == id))
        .collect();
    ids.sort();
    for id in ids {
        let pushes = waiting(&shelf(&id)?)?;
        // (else it is said with the files)
        if !pushes.is_empty() && !files::waits(&dir.join(format!("{id}.files"))) {
            out += &format!("{id}  {}\n", receipt::ended(&id)?);
        }
        for (about, push) in pushes {
            let number = about.file_stem().unwrap_or_default().display();
            out += &format!("{id}/{number}  {}\n", told(&push));
            out += &compared(&id, &about, &push);
        }
    }
    Ok(out)
}

/// Whether the server says that it changed each ref, or why not (without the
/// secret, if that is in its words).
fn accepted(answer: &[u8], push: &Waiting, secret: Option<&str>) -> Res<()> {
    let unreadable = "the server's answer cannot be read: look there before you send it again";
    let packets = |mut data: &[u8]| -> Res<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let (content, size) = line(data).ok().flatten().ok_or(unreadable)?;
            if size == 4 {
                break;
            }
            out.push(content.to_vec());
            data = &data[size..];
        }
        Ok(out)
    };
    let report = if push.side_band {
        let bands = packets(answer)?;
        let first = bands.iter().filter(|b| b[0] == 1);
        packets(&first.flat_map(|b| &b[1..]).copied().collect::<Vec<_>>())?
    } else {
        packets(answer)?
    };
    let lines: Vec<_> = report
        .iter()
        .map(|l| {
            let l = String::from_utf8_lossy(l);
            let l = l.strip_suffix('\n').unwrap_or(&l);
            secret.map_or(l.to_string(), |s| l.replace(s, "[the secret]"))
        })
        .collect();
    if lines.first().is_none_or(|l| l != "unpack ok") {
        return Err(format!("the server did not take it: {:?}", lines.first()));
    }
    let (taken, refused): (Vec<_>, Vec<_>) = (push.changes.iter().map(|c| &c.name))
        .partition(|name| lines.contains(&format!("ok {name}")));
    let Some(first) = refused.first() else {
        return Ok(());
    };
    let start = format!("ng {first} ");
    let why = lines.iter().find_map(|l| l.strip_prefix(&start));
    let taken = match taken.is_empty() {
        true => String::new(),
        false => format!(", but it took {taken:?}"),
    };
    Err(format!("the server refused {refused:?} ({why:?}){taken}"))
}

#[cfg(any(test, feature = "fuzzing"))]
fn fuzz_service() -> Service {
    toml::from_str("name = 'g'\nupstream = 'https://h'\nallow = []\npush = ['agent/**', 'fix']")
        .unwrap()
}

#[cfg(any(test, feature = "fuzzing"))]
fn fuzz_waiting(changes: Vec<Change>, side_band: bool) -> Waiting {
    Waiting {
        service: fuzz_service(),
        uri: String::new(),
        headers: Vec::new(),
        changes,
        options: Vec::new(),
        side_band,
        sha256: String::new(),
    }
}

/// The start of a push in pieces: it is read as in one, only branches of the agent
/// pass, and git does not read the answer of one that waits as a success.
#[cfg(any(test, feature = "fuzzing"))]
pub fn fuzz_push(data: &[u8]) {
    let whole = crate::fuzzing::pieces(data).collect::<Vec<_>>().concat();
    let mut one = List::default();
    let done = one.more(&whole);
    let mut list = List::default();
    let mut parts = Ok(false);
    for piece in crate::fuzzing::pieces(data) {
        parts = list.more(piece);
        if parts != Ok(false) {
            break;
        }
    }
    assert_eq!(parts, done);
    if done != Ok(true) {
        return;
    }
    assert_eq!((list.at, &list.changes), (one.at, &one.changes));
    assert_eq!(list.options, one.options);
    let agents = |c: &Change| c.name == "refs/heads/fix" || c.name.starts_with("refs/heads/agent/");
    assert!(!list.passes(&fuzz_service()) || list.changes.iter().all(agents));
    if let Some(answer) = list.answer().filter(|_| !list.changes.is_empty()) {
        let push = fuzz_waiting(list.changes.clone(), list.can("side-band-64k"));
        let why = accepted(&answer, &push, None).unwrap_err();
        assert!(why.contains(WAITS), "{why}");
    }
}

/// What is in the band of the report, which can cut its words in pieces.
#[cfg(any(test, feature = "fuzzing"))]
fn first_band(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some((size, _)) = data.split_first_chunk::<4>() {
        let size = std::str::from_utf8(size).ok();
        let size = size.and_then(|s| usize::from_str_radix(s, 16).ok());
        let Some(packet) = size.filter(|s| *s > 4).and_then(|s| data.get(4..s)) else {
            break;
        };
        out.extend(packet.strip_prefix(b"\x01").unwrap_or_default());
        data = &data[4 + packet.len()..];
    }
    out
}

/// The answer of a server to a push: it took it only when it says so.
#[cfg(any(test, feature = "fuzzing"))]
pub fn fuzz_answer(data: &[u8]) {
    let (side_band, data) = data
        .split_first()
        .map_or((false, data), |(b, d)| (*b == 1, d));
    let change = Change {
        name: "refs/heads/main".into(),
        old: "1".repeat(40),
        new: "2".repeat(40),
    };
    if accepted(data, &fuzz_waiting(vec![change], side_band), None).is_ok() {
        let report = if side_band {
            first_band(data)
        } else {
            data.to_vec()
        };
        let says = |words: &[u8]| report.windows(words.len()).any(|w| w == words);
        assert!(says(b"unpack ok") && says(b"ok refs/heads/main"));
    }
}

/// All of an answer, of which something new comes within each `limit`.
async fn whole<B: hyper::body::Body<Data = Bytes> + Unpin>(
    mut body: B,
    limit: Duration,
) -> Res<Vec<u8>>
where
    B::Error: std::fmt::Display,
{
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(limit, body.frame()).await {
            Err(_) => return Err("nothing more comes".into()),
            Ok(None) => return Ok(out),
            Ok(Some(frame)) => {
                let frame = frame.map_err(|e| e.to_string())?;
                out.extend(frame.into_data().unwrap_or_default());
            }
        }
    }
}

async fn send(push: &Waiting, body: Vec<u8>) -> Res<()> {
    if hex::encode(Sha256::digest(&body)) != push.sha256 {
        return Err("it is not what the agent sent: discard it".into());
    }
    let open = broker::opened(push.service.clone())?;
    let mut request = Request::post(&push.uri);
    for (name, value) in &push.headers {
        request = request.header(name, value);
    }
    let body: Body = Full::new(Bytes::from(body)).map_err(|e| match e {}).boxed();
    let mut request = request.body(body).map_err(|e| e.to_string())?;
    let mut secret = None;
    if let Some((name, value, text)) = open.secret {
        request.headers_mut().insert(name, value);
        secret = String::from_utf8(text).ok();
    }
    const LOOK: &str = "it may have been sent: look at the server before you send it again";
    let limit = Duration::from_secs(push.service.timeout);
    let answer = match tokio::time::timeout(limit, broker::client().request(request)).await {
        Err(_) => return Err(format!("no answer in time: {LOOK}")),
        Ok(Err(e)) if e.is_connect() => return Err(format!("the service is not reached: {e}")),
        Ok(Err(e)) => return Err(format!("the service does not answer: {e}: {LOOK}")),
        Ok(Ok(answer)) => answer,
    };
    let status = answer.status();
    if status.is_server_error() {
        return Err(format!("the service says {status}: {LOOK}"));
    }
    if !status.is_success() {
        return Err(format!("the service says {status}"));
    }
    let all = whole(answer.into_body(), limit).await;
    let all = all.map_err(|e| format!("the answer is not complete: {e}: {LOOK}"))?;
    accepted(&all, push, secret.as_deref())
}

/// Whether `later` does all that `push` would: its refs too, from the same start,
/// and its options.
/// (git does not count a push that waits, so the next one has it in it.)
fn replaces(later: &Waiting, push: &Waiting) -> bool {
    covers(later, push) && (push.options.iter()).all(|o| later.options.contains(o))
}

/// The same without the options.
fn covers(later: &Waiting, push: &Waiting) -> bool {
    let has = |c: &Change| (later.changes.iter()).any(|l| l.name == c.name && l.old == c.old);
    later.uri == push.uri && push.changes.iter().all(has)
}

/// The first two of which the server would take only one, and that ask for different
/// things.
fn either(pushes: &[(PathBuf, Waiting)]) -> Option<[&PathBuf; 2]> {
    pushes.iter().enumerate().find_map(|(i, (path, push))| {
        let later = &pushes[i + 1..];
        let (other, _) = later.iter().find(|(_, l)| covers(l, push))?;
        (!later.iter().any(|(_, l)| replaces(l, push))).then_some([path, other])
    })
}

/// Send the pushes that `name` names, in order, up to the first that fails.
pub fn keep(name: &str) -> Res<()> {
    let _lock = lock(name)?;
    let mut pushes = named(name)?;
    if let Some(two) = either(&pushes) {
        let [one, other] = two.map(|p| p.file_stem().unwrap_or_default().display().to_string());
        return Err(format!(
            "{one} and {other} change the same with other options: nothing was sent, name one ({name}/{other})"
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    while !pushes.is_empty() {
        // (the first that no later one does the work of)
        let needed = |i: &usize| !(pushes[i + 1..].iter()).any(|(_, p)| replaces(p, &pushes[*i].1));
        let at = (0..pushes.len()).find(needed).unwrap_or(0);
        let (about, push) = pushes.remove(at);
        let body = about.with_extension("push");
        let data = std::fs::read(&body).map_err(|e| format!("{}: {e}", body.display()))?;
        (runtime.block_on(send(&push, data)))
            .map_err(|e| format!("not sent in full: {}: {e}", told(&push)))?;
        println!("sent {}", told(&push));
        remove(&about).map_err(|e| format!("sent, but {} stays: {e}", about.display()))?;
        let later = pushes.split_off(at);
        let mut left = Vec::new();
        for (path, old) in pushes {
            if replaces(&push, &old) {
                remove(&path).map_err(|e| format!("sent, but {} stays: {e}", path.display()))?;
                println!("replaced by it: {}", told(&old));
            } else {
                left.push((path, old));
            }
        }
        left.extend(later);
        pushes = left;
    }
    Ok(())
}

/// Forget the pushes that `name` names.
pub fn discard(name: &str) -> Res<()> {
    let _lock = lock(name)?;
    for (about, push) in named(name)? {
        remove(&about).map_err(|e| format!("{}: {e}", about.display()))?;
        println!("discarded {}", told(&push));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";

    fn packet(text: &str) -> String {
        format!("{:04x}{text}", text.len() + 4)
    }

    fn push(refs: &[&str], words: &str) -> String {
        let mut out = String::new();
        for (i, name) in refs.iter().enumerate() {
            let words = if i == 0 { words } else { "" };
            out += &packet(&format!("{A} {B} {name}{words}"));
        }
        let options = match words.contains("push-options") {
            true => packet("merge\n") + "0000",
            false => String::new(),
        };
        out + "0000" + &options + "PACK"
    }

    fn list(data: &str) -> Result<List, &'static str> {
        let mut list = List::default();
        assert!(list.more(data.as_bytes())?, "not complete");
        Ok(list)
    }

    fn service() -> Service {
        toml::from_str(
            "name = 'git'\nupstream = 'https://h'\nallow = ['POST /**']\npush = ['agent/**', 'fix']",
        )
        .unwrap()
    }

    #[test]
    fn only_the_branches_of_the_agent_pass() {
        let all = "\0 report-status side-band-64k";
        for (refs, words, want) in [
            (&["refs/heads/agent/a"][..], all, true),
            (&["refs/heads/agent/a/b", "refs/heads/fix"], all, true),
            (&["refs/heads/main"], all, false),
            (&["refs/heads/agent/a", "refs/heads/main"], all, false),
            (&["refs/heads/agent"], all, false),
            (&["refs/heads/fix/x"], all, false),
            (&["refs/heads/agent/../main"], all, false),
            (&["refs/heads/Agent/a"], all, false),
            (&["refs/tags/agent/a"], all, false),
            (&["agent/a"], all, false),
            (&["HEAD"], all, false),
            (
                &["refs/heads/agent/a"],
                "\0 report-status push-options",
                false,
            ),
            (
                &["refs/heads/agent/a"],
                "\0report-status agent=git/2 object-format=sha1",
                true,
            ),
        ] {
            let list = list(&push(refs, words)).unwrap();
            assert_eq!(list.passes(&service()), want, "{refs:?} {words:?}");
        }
    }

    #[test]
    fn a_list_comes_in_any_parts() {
        let data = push(&["refs/heads/a", "refs/heads/b"], "\0 report-status");
        let whole = list(&data).unwrap();
        let mut parts = List::default();
        let done: Vec<_> = data
            .bytes()
            .take(data.len() - 4)
            .map(|b| parts.more(&[b]).unwrap())
            .collect();
        assert_eq!(done.iter().position(|d| *d), Some(done.len() - 1));
        assert_eq!(parts.changes, whole.changes);
        assert_eq!(whole.read, data.as_bytes());
    }

    #[test]
    fn what_a_server_could_read_in_another_way_is_refused() {
        let one = format!("{A} {B} refs/heads/a");
        for bad in [
            "+00a".into(),
            "0004".into(),
            "0001".into(),
            "zzzz".into(),
            packet("push-cert\0 x"),
            packet(&format!("{A} {B}")),
            packet(&format!("{A} {B} ")),
            packet(&format!("{A} {B} refs/heads/a b")),
            packet(&format!("{A} {B} refs/heads/a\u{1b}[2J")),
            packet(&format!("{A} {B} refs/heads/a\nrefs/heads/main")),
            packet(&format!("{A} {}", &one[1..])),
            packet(&one) + &packet(&format!("{one}\0 push-options")),
            packet("shallow x"),
            packet(&format!("{one}\0 push-options=1")),
            packet(&format!("{one}\0 side-band-64k=1")),
            packet(&format!("{one}\0 new-word")),
            packet(&format!("{one}\0 agent=a\tpush-options")),
            packet(&format!("{one}\0 agent=a\0 side-band-64k")),
        ] {
            assert!(list(&(bad.clone() + "0000")).is_err(), "{bad:?}");
        }
        assert!(List::default().more(&vec![b'1'; 2 * LIST]).is_err());
        let many = packet(&one).repeat(LIST / one.len() + 1);
        assert!(list(&(many + "0000")).is_err());
        let shallow = packet(&format!("shallow {A}")) + &packet(&one) + "0000";
        assert_eq!(list(&shallow).unwrap().changes.len(), 1);
        assert_eq!(list("0000").unwrap().changes, []);
    }

    #[test]
    fn the_answer_of_a_held_push_is_no_success() {
        for (words, side_band) in [
            ("\0 report-status-v2 side-band-64k", true),
            ("\0 report-status", false),
        ] {
            let list = list(&push(&["refs/heads/main"], words)).unwrap();
            let waiting = Waiting {
                service: service(),
                uri: String::new(),
                headers: vec![],
                changes: list.changes.clone(),
                options: vec![],
                side_band,
                sha256: String::new(),
            };
            let said = accepted(&list.answer().unwrap(), &waiting, None).unwrap_err();
            assert!(said.contains(WAITS), "{said}");
        }
        let silent = list(&push(&["refs/heads/main"], "")).unwrap();
        assert!(silent.answer().is_none());
    }

    #[test]
    fn a_push_is_sent_when_the_server_says_so_for_each_ref() {
        let waiting = Waiting {
            service: service(),
            uri: String::new(),
            headers: vec![],
            changes: list(&push(&["refs/heads/a", "refs/heads/b"], ""))
                .unwrap()
                .changes,
            options: vec![],
            side_band: false,
            sha256: String::new(),
        };
        let says = |lines: &[&str]| {
            let text: String = lines.iter().map(|l| packet(l)).collect();
            accepted((text + "0000").as_bytes(), &waiting, None).is_ok()
        };
        assert!(says(&[
            "unpack ok\n",
            "ok refs/heads/a\n",
            "ok refs/heads/b\n"
        ]));
        assert!(!says(&["unpack ok\n", "ok refs/heads/a\n"]));
        let half =
            packet("unpack ok\n") + &packet("ok refs/heads/a\n") + &packet("ng refs/heads/b old\n");
        let said = accepted((half + "0000").as_bytes(), &waiting, None).unwrap_err();
        assert!(said.contains("took [\"refs/heads/a\"]"), "{said}");
        assert!(!says(&[
            "unpack ok\n",
            "ok refs/heads/a\n",
            "ng refs/heads/b old\n"
        ]));
        assert!(!says(&[
            "unpack failed\n",
            "ok refs/heads/a\n",
            "ok refs/heads/b\n"
        ]));
        assert!(!says(&[]));
        assert!(accepted(b"<html>", &waiting, None).is_err());
        let leak = packet("unpack no tok-1 here\n") + "0000";
        let said = accepted(leak.as_bytes(), &waiting, Some("tok-1")).unwrap_err();
        assert!(said.contains("no [the secret] here"), "{said}");
        // (a space to Unicode, and a part of the name to git)
        let odd = list(&push(&["refs/heads/a\u{a0}"], "")).unwrap();
        let odd = fuzz_waiting(odd.changes, false);
        let taken = packet("unpack ok\n") + &packet("ok refs/heads/a\u{a0}\n") + "0000";
        accepted(taken.as_bytes(), &odd, None).unwrap();
    }

    #[test]
    fn the_pack_begins_after_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("1.push");
        let data = push(&["refs/heads/a", "refs/heads/b"], "\0 report-status");
        std::fs::write(&file, data.clone() + "0000 more of the pack").unwrap();
        let at = pack_at(&file).unwrap() as usize;
        assert_eq!(&data[at..], "PACK");
        let options = push(&["refs/heads/a"], "\0 push-options");
        std::fs::write(&file, &options).unwrap();
        assert_eq!(&options[pack_at(&file).unwrap() as usize..], "PACK");
        assert_eq!(list(&options).unwrap().options, ["merge"]);
        std::fs::write(&file, &data[..at - 4]).unwrap();
        assert!(pack_at(&file).is_err());
    }

    #[test]
    fn a_later_push_replaces_one_from_the_same_start_only() {
        let waiting = |refs: &[&str]| Waiting {
            service: service(),
            uri: String::new(),
            headers: vec![],
            changes: list(&push(refs, "")).unwrap().changes,
            options: vec![],
            side_band: false,
            sha256: String::new(),
        };
        let (a, b) = ("refs/heads/a", "refs/heads/b");
        assert!(replaces(&waiting(&[a, b]), &waiting(&[b, a])));
        assert!(replaces(&waiting(&[a, b]), &waiting(&[a])));
        assert!(!replaces(&waiting(&[a]), &waiting(&[a, b])));
        let mut next = waiting(&[a]);
        next.changes[0].old = B.into();
        assert!(!replaces(&next, &waiting(&[a])));
        let mut merges = waiting(&[a]);
        merges.options = vec!["merge".into()];
        assert!(!replaces(&waiting(&[a]), &merges), "nobody would merge");
        assert!(replaces(&merges, &waiting(&[a])));
        let all = |l: &[&Waiting]| -> Vec<(PathBuf, Waiting)> {
            let copy = |w: &Waiting| serde_json::from_slice(&serde_json::to_vec(w).unwrap());
            (l.iter().enumerate())
                .map(|(i, w)| (format!("{i}.json").into(), copy(w).unwrap()))
                .collect()
        };
        let plain = waiting(&[a]);
        let two = all(&[&merges, &plain]);
        assert_eq!(either(&two), Some([&two[0].0, &two[1].0]));
        for good in [
            all(&[&plain, &merges]),
            all(&[&merges, &plain, &merges]),
            all(&[&merges]),
        ] {
            assert_eq!(either(&good), None);
        }
        assert!(told(&merges).ends_with("with the options [\"merge\"]"));
    }

    #[test]
    fn a_push_that_is_not_saved_takes_no_room() {
        let used = Arc::new(AtomicUsize::new(0));
        let room = || Room {
            used: used.clone(),
            size: 0,
        };
        let mut one = room();
        one.take(HELD).unwrap();
        assert!(room().take(1).is_err());
        assert_eq!(used.load(Ordering::Relaxed), HELD);
        drop(one);
        assert_eq!(used.load(Ordering::Relaxed), 0);
        let mut one = room();
        one.take(HELD).unwrap();
        one.stays();
        assert_eq!(used.load(Ordering::Relaxed), HELD);
    }

    #[test]
    fn an_answer_that_stops_is_not_waited_for() {
        struct Stops(Option<Bytes>);
        impl hyper::body::Body for Stops {
            type Data = Bytes;
            type Error = std::convert::Infallible;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>>
            {
                match self.0.take() {
                    Some(data) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(data)))),
                    None => std::task::Poll::Pending,
                }
            }
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let limit = Duration::from_secs(600);
            let all = whole(Full::new(Bytes::from("ok")), limit).await;
            assert_eq!(all.unwrap(), b"ok");
            let stops = Stops(Some(Bytes::from("ok")));
            assert!(whole(stops, limit).await.is_err());
        });
    }

    #[test]
    fn an_id_is_no_path() {
        for bad in ["", "..", "../x", "a/b", "0g"] {
            assert!(shelf(bad).is_err(), "{bad:?}");
        }
    }
}
