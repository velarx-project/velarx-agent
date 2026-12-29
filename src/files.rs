// SPDX-License-Identifier: Apache-2.0
//! The copy of the workspace an agent works in, and what the user keeps of it.
//! The agent made what is in the copy, and the user may have changed the
//! workspace meanwhile: each path is opened from its root, through no link.
use crate::tree::{self, Found, Tree, MISSING, REST, SOCKET, SPECIAL, TOO_LARGE};
use crate::{receipt, Res};
use rustix::fs::{
    mkdirat, openat, openat2, renameat, symlinkat, unlinkat, AtFlags, FlockOperation, Mode, OFlags,
    ResolveFlags,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions, Permissions};
use std::io::ErrorKind::NotFound;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use velarx_sys::fd::proc_path;

/// What the copy is of, and what was in it at the start.
#[derive(Serialize, Deserialize)]
struct About {
    workspace: PathBuf,
    before: Tree,
    /// The boot in which the copy was made, until all of it is on the disk: see `save`.
    // (one that does not say it is not trusted)
    #[serde(deserialize_with = "Option::deserialize")]
    boot: Option<String>,
}

impl About {
    fn of(home: &Path) -> Res<Self> {
        let file = about_of(home);
        let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", file.display());
        let text = std::fs::read(&file).map_err(|e| bad(&e))?;
        serde_json::from_slice(&text).map_err(|e| bad(&e))
    }

    /// Whether nobody knows that all of the copy got to the disk: files in it may be
    /// empty, and look as if the agent did that.
    fn lost(&self) -> Res<bool> {
        Ok(match &self.boot {
            Some(then) => *then != boot()?,
            None => false,
        })
    }
}

/// Which boot of the machine this is.
fn boot() -> Res<String> {
    let file = "/proc/sys/kernel/random/boot_id";
    let id = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    Ok(id.trim().into())
}

/// A `keep` that began: what it needs to go on when it is stopped.
#[derive(Default, Serialize, Deserialize)]
struct Began {
    /// The name of its `Stage`.
    stage: String,
    /// The directories it makes writable for a time, and what they were.
    opened: Tree,
}

/// What a directory is while a `keep` works in it.
const OPEN: &str = "directory mode 0700";
/// The start of the name of a `Stage`.
const STAGE: &str = ".velarx-agent-";

impl Began {
    /// The one that `home` tells of. One that cannot be read is an error, never
    /// a guess: what it names is removed.
    fn read(file: &Path) -> Res<Option<Self>> {
        let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", file.display());
        let text = match std::fs::read(file) {
            Err(e) if e.kind() == NotFound => return Ok(None),
            text => text.map_err(|e| bad(&e))?,
        };
        let began: Self = serde_json::from_slice(&text).map_err(|e| bad(&e))?;
        let id = began.stage.strip_prefix(STAGE).unwrap_or_default();
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad(&"it names no directory of a keep"));
        }
        Ok(Some(began))
    }
}

/// Where the copy of the run `id` is.
pub fn home(id: &str) -> Res<PathBuf> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{id:?} is not the ID of a run"));
    }
    Ok(receipt::receipts_dir()?.join(format!("{id}.files")))
}

/// The copy itself, in `home`.
pub fn tree_of(home: &Path) -> PathBuf {
    home.join("tree")
}

fn about_of(home: &Path) -> PathBuf {
    home.join("about.json")
}

/// Copy the workspace. What a run may not start with is refused: see
/// `tree::may_start`. So is one of the files `guarded`, by device and inode.
pub fn copy(workspace: &Path, home: &Path, guarded: &BTreeSet<(u64, u64)>) -> Res<()> {
    crate::private_dir(home)?;
    let to = tree_of(home);
    let (mut dirs, mut bad) = (Vec::new(), None);
    tree::walk(workspace, false, &mut |name, found| {
        if bad.is_none() {
            bad = copy_one(name, found, &to, &mut dirs, guarded)
                .err()
                .map(|e| format!("the workspace cannot be used: {name}: {e}"));
        }
    });
    if let Some(bad) = bad {
        return Err(bad);
    }
    // (last: nothing could be made in one that is closed)
    for (dir, mode) in dirs.iter().rev() {
        std::fs::set_permissions(dir, Permissions::from_mode(*mode))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

fn copy_one(
    name: &str,
    found: Found,
    to: &Path,
    dirs: &mut Vec<(PathBuf, u32)>,
    guarded: &BTreeSet<(u64, u64)>,
) -> Res<()> {
    let (from, meta) = found?;
    let to = to.join(tree::path_of(name));
    let (kind, mode) = (meta.file_type(), meta.mode() & 0o7777);
    let done = if kind.is_dir() {
        dirs.push((to.clone(), mode));
        std::fs::create_dir(&to)
    } else if kind.is_symlink() {
        std::fs::read_link(from).and_then(|l| std::os::unix::fs::symlink(l, &to))
    } else if !kind.is_file() {
        return Err("a socket, a FIFO or a device".into());
    } else if mode & 0o6000 != 0 {
        return Err("a setuid file".into());
    } else {
        let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32;
        let from = OpenOptions::new().read(true).custom_flags(flags).open(from);
        let new = |mut from: File| {
            let is = from.metadata()?;
            if guarded.contains(&(is.dev(), is.ino())) {
                let why = "a hard link to a file that the agent must not reach";
                return Err(std::io::Error::other(why));
            }
            let mut to = new_file(&to)?;
            std::io::copy(&mut from, &mut to)?;
            to.set_permissions(Permissions::from_mode(mode))?;
            // (make and its like go by it)
            to.set_modified(meta.modified()?)
        };
        from.and_then(new)
    };
    done.map_err(|e| e.to_string())
}

fn new_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

/// Say what is in the copy, before the agent starts: from now on it waits.
pub fn begin(home: &Path, workspace: &Path, before: &Tree) -> Res<()> {
    if before.values().any(|what| what.starts_with(TOO_LARGE)) {
        return Err("the workspace cannot be copied: it has more than 4 GiB (see in_place)".into());
    }
    let about = About {
        workspace: workspace.into(),
        before: before.clone(),
        boot: Some(boot()?),
    };
    tell(home, &about)
}

fn tell(home: &Path, about: &About) -> Res<()> {
    let text = serde_json::to_vec(about).map_err(|e| e.to_string())?;
    let file = about_of(home);
    write_whole(&file, &text).map_err(|e| format!("{}: {e}", file.display()))
}

/// Get all of the copy to the disk, and only then say that it is there.
fn save(home: &Path) -> Res<()> {
    let mut about = About::of(home)?;
    if about.boot.is_none() {
        return Ok(());
    }
    if about.lost()? {
        return Err(format!(
            "the machine was restarted before all of this copy was known to be on the disk, or a write failed: files in it may be empty or old, so nothing was written (they are in {})",
            tree_of(home).display()
        ));
    }
    let synced = open_root(home).and_then(|dir| Ok(rustix::fs::syncfs(dir)?));
    // (the kernel tells of a failed write only once)
    about.boot = synced.is_err().then(|| "a write failed".into());
    tell(home, &about)?;
    synced.map_err(|e| format!("{}: {e}", home.display()))
}

/// Write a file that is there with all of `data`, or not at all.
pub fn write_whole(file: &Path, data: &[u8]) -> std::io::Result<()> {
    let part = file.with_extension("part");
    match std::fs::remove_file(&part) {
        Err(e) if e.kind() != NotFound => return Err(e),
        _ => {}
    }
    let mut f = new_file(&part)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&part, file)?;
    open_root(file.parent().unwrap_or(Path::new("/")))?.sync_all()
}

/// Whether a copy waits for the user.
pub fn waits(home: &Path) -> bool {
    about_of(home).is_file()
}

fn remove(dir: &Path) -> Res<()> {
    match velarx_base::tree::remove_dir_all_confined(dir) {
        Err(e) if e.kind() != NotFound => Err(format!("{}: {e}", dir.display())),
        _ => Ok(()),
    }
}

/// Remove a copy. What it was of goes first: without a part of its files it would
/// say that the agent deleted them.
fn forget(home: &Path) -> Res<()> {
    let about = about_of(home);
    match std::fs::remove_file(&about) {
        Err(e) if e.kind() != NotFound => return Err(format!("{}: {e}", about.display())),
        Err(_) => {}
        Ok(()) => {
            let synced = open_root(home).and_then(|dir| dir.sync_all());
            synced.map_err(|e| format!("{}: {e}", home.display()))?;
        }
    }
    remove(home)
}

/// After a run without a receipt: the copy goes if no agent ran in it, or nothing in
/// it is changed.
pub fn settle(home: &Path) -> Res<()> {
    // (the run looked at it already, and the user may want it now)
    let seen = waits(home) && home.with_extension("json").exists();
    if seen && About::of(home)?.boot.is_none() {
        return Ok(());
    }
    // (else the user is at work with it, or it is gone)
    let Ok(Some(_lock)) = lock(home) else {
        return Ok(());
    };
    if waits(home) && (seen || !Kept::of(home, None)?.changed.is_empty()) {
        // (if this fails, `keep` says why)
        let _ = save(home);
        return Ok(());
    }
    forget(home)
}

/// After a run, by itself: what waits, if anything does. `after` is the last look.
pub fn ended(home: &Path, after: &tree::Look) -> Res<Option<String>> {
    let kept = Kept::of(home, Some(after))?;
    if kept.changed.is_empty() {
        return forget(home).map(|()| None);
    }
    let mut told = kept.told();
    if let Err(e) = save(home) {
        told += &format!("; NOT SAFE on the disk yet: {e}");
    }
    Ok(Some(told))
}

/// The names of what the agent changed.
#[derive(Default)]
struct Sorted<'a> {
    changed: Vec<&'a str>,
    deleted: Vec<&'a str>,
    new: Vec<&'a str>,
    /// Git's own.
    git: Vec<&'a str>,
    /// Not all is in the record.
    more: bool,
}

impl Sorted<'_> {
    /// A line for each kind, with all names if it is for the run `only`.
    fn told(&self, id: &str, only: bool) -> String {
        let limit = if only { usize::MAX } else { NAMES };
        let mut kinds = vec![
            ("changed", &self.changed),
            ("deleted", &self.deleted),
            ("new", &self.new),
        ];
        if only {
            kinds.push(("in .git", &self.git));
        }
        let mut out = String::new();
        for (kind, names) in kinds.iter().filter(|(_, names)| !names.is_empty()) {
            let first: Vec<_> = names.iter().take(limit).map(|n| quoted(n)).collect();
            out += &format!("    {kind}: {}", first.join(", "));
            if names.len() > limit {
                let more = names.len() - limit;
                out += &format!(" and {more} MORE (velarx-agent held {id})");
            }
            out.push('\n');
        }
        if self.more {
            out += "    and what is not recorded: there are too many files\n";
        }
        out
    }
}

/// A name of `tree`, for the user.
fn quoted(name: &str) -> String {
    match tree::path_of(name) {
        path if path.as_os_str().is_empty() => "\".\"".into(),
        path => format!("{path:?}"),
    }
}

/// How many names of a kind are shown.
const NAMES: usize = 20;

/// A copy that waits, and what the agent changed in it.
struct Kept {
    home: PathBuf,
    about: About,
    after: Tree,
    changed: Tree,
}

fn is_dir(what: Option<&String>) -> bool {
    what.is_some_and(|w| w.starts_with("directory"))
}

/// The names of the directories above `name`.
fn above(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('/').map(|(i, _)| &name[..i.max(1)])
}

/// What `keep` makes of `what`, which was `before`: with no setuid bit, and not open
/// for others to write to, unless it was so.
fn wanted(before: Option<&String>, what: &str) -> String {
    let mode = |what: &str| {
        let (rest, mode) = what.rsplit_once(" mode ")?;
        Some((rest.to_string(), u32::from_str_radix(mode, 8).ok()?))
    };
    let was = before.and_then(|b| mode(b)).map_or(0, |(_, mode)| mode);
    match mode(what) {
        Some((rest, mode)) if !what.starts_with("link") => {
            format!("{rest} mode {:04o}", mode & (0o755 | was))
        }
        _ => what.into(),
    }
}

/// Whether git runs what this file says, at the user's next command.
fn runs(name: &str) -> bool {
    let mut parts = name.split('/').skip_while(|p| *p != ".git").skip(1);
    let last = name.rsplit('/').next().unwrap_or_default();
    // (a link or a file in place of .git names another repository)
    last == ".git"
        || parts.any(|p| p == "hooks")
        || name.contains("/.git/") && (last.starts_with("config") || last == "commondir")
}

impl Kept {
    fn of(home: &Path, earlier: Option<&tree::Look>) -> Res<Self> {
        let about = About::of(home)?;
        let after = tree::look(&tree_of(home), true, earlier).tree;
        let changed = (tree::changes(&about.before, &after).into_iter())
            .map(|(name, what)| {
                let what = wanted(about.before.get(&name), &what);
                (name, what)
            })
            .filter(|(name, what)| about.before.get(name) != Some(what))
            .collect();
        Ok(Self {
            home: home.into(),
            about,
            after,
            changed,
        })
    }

    /// What the agent changed.  A new or deleted directory is not named when what was
    /// in it is.
    fn sorted(&self) -> Sorted<'_> {
        let parents: BTreeSet<_> = self.changed.keys().flat_map(|n| above(n)).collect();
        let mut out = Sorted::default();
        for (name, what) in &self.changed {
            let before = self.about.before.get(name);
            let gone = what == "deleted";
            let dir = is_dir(if gone { before } else { Some(what) });
            if name == REST {
                out.more = true;
            } else if name.split('/').any(|part| part == ".git") {
                out.git.push(name);
            } else if dir && (gone || before.is_none()) && parents.contains(name.as_str()) {
                continue;
            } else if gone {
                out.deleted.push(name);
            } else if before.is_none() {
                out.new.push(name);
            } else {
                out.changed.push(name);
            }
        }
        out
    }

    /// (a name in it is the agent's: `tree` made it safe for a terminal)
    fn told(&self) -> String {
        let sorted = self.sorted();
        let mut out = format!(
            "{:?}: {} new, {} changed, {} deleted",
            self.about.workspace,
            sorted.new.len(),
            sorted.changed.len(),
            sorted.deleted.len()
        );
        if !sorted.git.is_empty() {
            out += &format!(", and {} in .git", sorted.git.len());
        }
        let traps: Vec<_> = (self.changed.iter())
            .filter(|(name, what)| *what != "deleted" && !is_dir(Some(what)) && runs(name))
            .map(|(name, _)| quoted(name))
            .collect();
        if !traps.is_empty() {
            out += &format!("; git would run or obey: {}", some(&traps));
        }
        out
    }

    /// What is to be done in the workspace, which is `now` so; or an error if the
    /// user changed any of it too. A keep that `began` may have left what no user did:
    /// see `half_done`.
    fn todo(&self, now: &Tree, began: Option<&Began>) -> Res<Vec<(&str, &str)>> {
        let before = &self.about.before;
        if now.contains_key(REST) {
            return Err("the workspace is too large to compare".into());
        }
        let (mut todo, mut clash) = (Vec::new(), Vec::new());
        for (name, what) in &self.changed {
            if what.starts_with(MISSING) {
                return Err(format!("not all of the copy can be read: {name}: {what}"));
            }
            let unread = |n: &&str| now.get(*n).is_some_and(|w| w.starts_with(MISSING));
            if let Some(dir) = above(name).chain([name.as_str()]).find(unread) {
                return Err(format!("not all of the workspace can be read: {dir}"));
            }
            let is = now.get(name);
            let gone = what == "deleted";
            if [SOCKET, SPECIAL].contains(&what.as_str())
                || is == Some(what)
                || gone && is.is_none()
            {
                continue;
            }
            let both = is_dir(is) && is_dir(Some(what));
            let half = began.is_some_and(|b| self.half_done(b, name, is, what));
            if both && !before.contains_key(name) && !half {
                // (the user made it too)
                continue;
            }
            todo.push((name.as_str(), what.as_str()));
            if is != before.get(name) && !half {
                clash.push(name.as_str());
            }
            // (a link in place of one would lead out)
            clash.extend(above(name).filter(|dir| {
                let made = is_dir(self.changed.get(*dir)) && !before.contains_key(*dir);
                *dir != name && !is_dir(now.get(*dir)) && !made && !is_dir(self.replaced(dir))
            }));
            if is_dir(is) && !is_dir(Some(what)) {
                let inside = format!("{name}/");
                let inside = now.range(inside.clone()..).take_while({
                    let inside = inside.clone();
                    move |(n, _)| n.starts_with(&inside)
                });
                let new = inside.map(|(n, _)| n.as_str());
                clash.extend(new.filter(|n| !before.contains_key(*n)));
            }
        }
        clash.sort_unstable();
        clash.dedup();
        if clash.is_empty() {
            return Ok(todo);
        }
        Err(format!(
            "changed since by somebody else, so nothing was written: {} (the agent's files are in {})",
            some(&clash),
            tree_of(&self.home).display()
        ))
    }

    /// Whether something `is` as a keep leaves it when it is stopped: gone, to become
    /// a directory or no more be one; or a directory without its mode yet.
    fn half_done(&self, began: &Began, name: &str, is: Option<&String>, what: &str) -> bool {
        let before = self.about.before.get(name);
        let new_dir = what.starts_with("directory") && !is_dir(before);
        let turned =
            before.is_some() && what != "deleted" && is_dir(before) != is_dir(Some(&what.into()));
        match is {
            None => turned,
            Some(is) => is == OPEN && (new_dir || began.opened.contains_key(name)),
        }
    }

    /// What a directory became that was something else before.
    fn replaced(&self, name: &str) -> Option<&String> {
        let was = self.about.before.get(name);
        self.changed.get(name).filter(|_| !is_dir(was))
    }

    /// Whether what is `todo` is still about what the look `first` saw: an editor may
    /// have saved a file since.
    fn still(&self, first: &tree::Look, todo: &[(&str, &str)]) -> Res<()> {
        let now = tree::look(&self.about.workspace, false, Some(first)).tree;
        let other = |name: &&str| now.get(*name) != first.tree.get(*name);
        let other: Vec<_> = todo.iter().map(|(name, _)| *name).filter(other).collect();
        match other.is_empty() {
            true => Ok(()),
            false => Err(format!("changed just now: {}", some(&other))),
        }
    }

    fn keep(&self) -> Res<()> {
        save(&self.home)?;
        let real = &self.about.workspace;
        let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", real.display());
        let root = open_real(real)?;
        alone_in(&root, real)?;
        let mark = self.home.join("applying.json");
        let began = Began::read(&mark)?;
        if let Some(began) = &began {
            remove(&real.join(&began.stage))?;
        }
        let first = tree::look(real, false, None);
        let now = &first.tree;
        let todo = self.todo(now, began.as_ref())?;
        let copy = open_root(&tree_of(&self.home)).map_err(|e| e.to_string())?;
        let again = began.is_some();
        let mut work = Began {
            stage: format!("{STAGE}{}", receipt::random_id()?),
            opened: closed(now, &todo),
        };
        // (another mode than OPEN is one that the user gave it since, or its own)
        let left = began.unwrap_or_default().opened.into_iter();
        work.opened
            .extend(left.filter(|(name, _)| now.get(name).is_some_and(|is| is == OPEN)));
        let text = serde_json::to_vec(&work).map_err(|e| e.to_string())?;
        write_whole(&mark, &text).map_err(|e| format!("{}: {e}", mark.display()))?;
        // (in the workspace: from there each file gets to its place in one step)
        let filled = Stage::new(real, &root, &work.stage).and_then(|stage| {
            for (i, (name, what)) in todo.iter().enumerate() {
                (stage.take(i, &copy, name, what))
                    .map_err(|e| format!("nothing was written: {name}: {e}"))?;
            }
            // (else a power loss could leave empty files in their places)
            rustix::fs::syncfs(&root).map_err(|e| format!("nothing was written: {e}"))?;
            (self.still(&first, &todo)).map_err(|e| format!("nothing was written: {e}"))?;
            Ok(stage)
        });
        let stage = match filled {
            Ok(stage) => stage,
            Err(e) => {
                if !again {
                    let _ = std::fs::remove_file(&mark);
                }
                return Err(e);
            }
        };
        for name in work.opened.keys() {
            let _ = set_mode(&root, name, OPEN);
        }
        let done = self.write(&root, &stage, &todo);
        drop(stage);
        for (name, was) in &work.opened {
            // (its new mode, if the agent gave it one: a keep that was stopped may have set
            // it.  A directory that both made is the user's.)
            let new = (self.changed.get(name))
                .filter(|_| done.is_ok() && self.about.before.contains_key(name));
            let _ = set_mode(&root, name, new.unwrap_or(was));
        }
        done.map_err(|(name, e)| format!("written in part, up to {name}: {e} (keep it again)"))?;
        // (the copy goes now)
        rustix::fs::syncfs(&root).map_err(|e| bad(&e))
    }

    fn write<'a>(
        &self,
        root: &File,
        stage: &Stage,
        todo: &[(&'a str, &str)],
    ) -> Result<(), (&'a str, Errno)> {
        for (name, what) in todo.iter().rev() {
            let was_dir = is_dir(self.about.before.get(*name));
            if *what == "deleted" || was_dir && !what.starts_with("directory") {
                let place = Spot::of(root, name).and_then(|s| s.remove(was_dir));
                place.map_err(|e| (*name, e))?;
            }
        }
        for (i, (name, what)) in todo.iter().enumerate() {
            if *what != "deleted" {
                stage.put(i, root, name, what).map_err(|e| (*name, e))?;
            }
        }
        for (name, what) in todo.iter().rev() {
            if what.starts_with("directory") {
                set_mode(root, name, what).map_err(|e| (*name, e))?;
            }
        }
        Ok(())
    }
}

fn set_mode(root: &File, name: &str, what: &str) -> Result<(), Errno> {
    let dir = open_in(root, &tree::path_of(name), OFlags::DIRECTORY)?;
    rustix::fs::fchmod(dir, mode(what))
}

/// The directories that something is to be done in and that are not writable.
fn closed(now: &Tree, todo: &[(&str, &str)]) -> Tree {
    let used: BTreeSet<_> = (todo.iter())
        .filter_map(|(name, _)| above(name).filter(|dir| dir != name).last())
        .collect();
    let closed = |name: &str, what: &String| {
        let open = mode(what).contains(Mode::WUSR | Mode::XUSR);
        is_dir(Some(what)) && !open && used.contains(name)
    };
    (now.iter())
        .filter(|(name, what)| closed(name, what))
        .map(|(name, what)| (name.clone(), what.clone()))
        .collect()
}

/// The first of many names.
fn some<S: Borrow<str>>(names: &[S]) -> String {
    let more = names.len().saturating_sub(8);
    let first = names[..names.len() - more].join(" ");
    match more {
        0 => first,
        _ => format!("{first} and {more} more"),
    }
}

/// The permissions in what `tree` says of something.
fn mode(what: &str) -> Mode {
    let text = what.rsplit(' ').next().unwrap_or_default();
    Mode::from_raw_mode(u32::from_str_radix(text, 8).unwrap_or(0o600) & 0o7777)
}

fn open_root(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::DIRECTORY | OFlags::NOFOLLOW).bits() as i32)
        .open(path)
}

/// Open what is below `root`, through no link and no wait on a FIFO.
fn open_in(root: &File, path: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
    let path = match path.as_os_str().is_empty() {
        true => Path::new("."),
        false => path,
    };
    openat2(
        root,
        path,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
}

/// A name in an open directory.
struct Spot {
    dir: OwnedFd,
    name: OsString,
}

impl Spot {
    fn of(root: &File, name: &str) -> Result<Self, Errno> {
        let path = tree::path_of(name);
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(Errno::INVAL);
        };
        Ok(Self {
            dir: open_in(root, dir, OFlags::PATH | OFlags::DIRECTORY)?,
            name: name.into(),
        })
    }

    fn remove(&self, dir: bool) -> Result<(), Errno> {
        let flags = match dir {
            true => AtFlags::REMOVEDIR,
            false => AtFlags::empty(),
        };
        match unlinkat(&self.dir, &self.name, flags) {
            Err(Errno::NOENT) => Ok(()),
            done => done,
        }
    }
}

/// A directory with all that is new, until all of it is there.
struct Stage {
    path: PathBuf,
    dir: File,
}

impl Stage {
    fn new(real: &Path, root: &File, name: &str) -> Res<Self> {
        let path = real.join(name);
        let dir = mkdirat(root, name, Mode::RWXU)
            .and_then(|()| open_in(root, Path::new(name), OFlags::DIRECTORY))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let dir = dir.into();
        Ok(Self { path, dir })
    }

    fn take(&self, i: usize, copy: &File, name: &str, what: &str) -> std::io::Result<()> {
        if what == "deleted" || what.starts_with("directory") {
            return Ok(());
        }
        if what.starts_with("link") {
            let from = Spot::of(copy, name)?;
            let link = rustix::fs::readlinkat(&from.dir, &from.name, Vec::new())?;
            symlinkat(link, &self.dir, i.to_string())?;
            return Ok(());
        }
        let path = tree::path_of(name);
        let from = open_in(copy, &path, OFlags::NONBLOCK).or_else(|e| match e {
            // (the agent closed it to the user too)
            Errno::ACCESS => {
                let closed = open_in(copy, &path, OFlags::PATH)?;
                let was = Mode::from_raw_mode(rustix::fs::fstat(&closed)?.st_mode);
                rustix::fs::chmod(proc_path(&closed), Mode::RUSR)?;
                let from = open_in(copy, &path, OFlags::NONBLOCK);
                rustix::fs::chmod(proc_path(&closed), was)?;
                from
            }
            _ => Err(e),
        });
        let mut from = File::from(from?);
        // (by the open directory: another agent could put a link in place of it)
        let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mut to = File::from(openat(&self.dir, i.to_string(), new, Mode::RUSR)?);
        std::io::copy(&mut from, &mut to)?;
        Ok(rustix::fs::fchmod(&to, mode(what))?)
    }

    fn put(&self, i: usize, root: &File, name: &str, what: &str) -> Result<(), Errno> {
        if !what.starts_with("directory") {
            let to = Spot::of(root, name)?;
            return renameat(&self.dir, i.to_string(), &to.dir, &to.name);
        }
        if name == "/" {
            return Ok(());
        }
        let to = Spot::of(root, name)?;
        match mkdirat(&to.dir, &to.name, Mode::RWXU) {
            Err(Errno::EXIST) => {}
            made => return made,
        }
        match open_in(root, &tree::path_of(name), OFlags::PATH | OFlags::DIRECTORY) {
            Ok(_) => Ok(()),
            // (a file was there)
            Err(_) => {
                to.remove(false)?;
                mkdirat(&to.dir, &to.name, Mode::RWXU)
            }
        }
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = remove(&self.path);
    }
}

/// The workspace, for the one that changes it: for a `keep`, or for an agent.
fn open_real(real: &Path) -> Res<File> {
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", real.display());
    if real.canonicalize().map_err(|e| bad(&e))? != *real {
        return Err(bad(&"it is a link now"));
    }
    open_root(real).map_err(|e| bad(&e))
}

fn alone_in(root: &File, real: &Path) -> Res<()> {
    rustix::fs::flock(root, FlockOperation::NonBlockingLockExclusive).map_err(|_| {
        let who = "another keep, or an agent with in_place, is at work there";
        format!("{}: {who}", real.display())
    })
}

/// Let no `keep` write to the workspace while an agent changes it: until the file is
/// closed. (One of a directory in it or around it can: the agent sees and changes
/// only what it may anyway.)
pub fn at_work(real: &Path) -> Res<File> {
    let root = open_real(real)?;
    rustix::fs::flock(&root, FlockOperation::NonBlockingLockShared)
        .map_err(|_| format!("{}: a keep is at work there", real.display()))?;
    Ok(root)
}

/// Take away what a `keep` that was stopped left in the workspace for itself, and close
/// the directories that it opened.
fn give_up(home: &Path) -> Res<()> {
    let find = |began| {
        let real = About::of(home)?.workspace;
        Ok((began, open_real(&real)?, real))
    };
    let found = Began::read(&home.join("applying.json"));
    let (began, root, real) = match found.and_then(|b| b.map(find).transpose()) {
        Ok(None) => return Ok(()),
        Ok(Some(found)) => found,
        // (it is not found later either)
        Err(e) => {
            eprintln!("velarx-agent: what a keep that was stopped left stays: {e}");
            return Ok(());
        }
    };
    alone_in(&root, &real)?;
    remove(&real.join(&began.stage))?;
    for (name, was) in &began.opened {
        let bad = |e: Errno| format!("{name}: {e}");
        let dir = match open_in(&root, &tree::path_of(name), OFlags::DIRECTORY) {
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
            dir => dir.map_err(bad)?,
        };
        // (another mode is one that the user gave it since)
        let is = Mode::from_raw_mode(rustix::fs::fstat(&dir).map_err(bad)?.st_mode);
        if is == mode(OPEN) {
            rustix::fs::fchmod(&dir, mode(was)).map_err(bad)?;
        }
    }
    Ok(())
}

/// The copies that wait, of all runs.
pub fn list(only: Option<&str>) -> Res<String> {
    let dir = receipt::receipts_dir()?;
    let mut homes: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension() == Some(OsStr::new("files")) && waits(p))
        .collect();
    homes.sort();
    let mut out = String::new();
    for home in homes {
        let id = home.file_stem().unwrap_or_default().display().to_string();
        if only.is_some_and(|only| only != id) {
            continue;
        }
        // (one that cannot be read does not hide the others)
        out += &match open(&id) {
            Ok(None) => continue,
            Err(e) => format!("{id}/files  {e}\n"),
            Ok(Some((_lock, kept))) => format!(
                "{id}/files  {}\n    {}\n{}{}    diff -r {:?} {:?}\n",
                kept.told(),
                receipt::ended(&id)?,
                match kept.about.lost()? {
                    true => "    NOT SAFE: files in this copy may be empty or old after a restart or a failed write; keep refuses it\n",
                    false => "",
                },
                kept.sorted().told(&id, only.is_some()),
                kept.about.workspace,
                tree_of(&home)
            ),
        };
    }
    Ok(out)
}

/// The lock of the one who works with a copy, unless another has it; none if there is
/// no copy.
pub fn lock(home: &Path) -> Res<Option<File>> {
    let bad = |e: std::io::Error| format!("{}: {e}", home.display());
    let dir = match open_root(home) {
        Err(e) if e.kind() == NotFound => return Ok(None),
        dir => dir.map_err(bad)?,
    };
    rustix::fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "it is in use: its run has not ended, or another command is at work")?;
    Ok(Some(dir))
}

/// The lock of the copy of the run `id`, if one waits and its sandbox is gone.
fn locked(id: &str) -> Res<Option<(File, PathBuf)>> {
    let home = home(id)?;
    let Some(lock) = lock(&home)? else {
        return Ok(None);
    };
    if !waits(&home) {
        return Ok(None);
    }
    if crate::run::may_go_on(id)? {
        return Err(format!("the run {id} has not ended"));
    }
    Ok(Some((lock, home)))
}

fn open(id: &str) -> Res<Option<(File, Kept)>> {
    let Some((lock, home)) = locked(id)? else {
        return Ok(None);
    };
    // (its run and the broker may both have been killed; if this fails, `keep` says why)
    let _ = save(&home);
    Ok(Some((lock, Kept::of(&home, None)?)))
}

/// The copy of the run `id` that waits, with its lock: `home`, and the workspace
/// it is of.
pub fn copy_of(id: &str) -> Res<Option<(File, PathBuf, PathBuf)>> {
    let Some((lock, home)) = locked(id)? else {
        return Ok(None);
    };
    let workspace = About::of(&home)?.workspace;
    Ok(Some((lock, home, workspace)))
}

/// Bring what the agent of the run `id` changed into its workspace: whether
/// anything waited.
pub fn keep(id: &str) -> Res<bool> {
    let Some((_lock, kept)) = open(id)? else {
        return Ok(false);
    };
    kept.keep()?;
    println!("kept {}", kept.told());
    for (name, what) in &kept.after {
        if [SOCKET, SPECIAL].contains(&what.as_str()) {
            println!("left out: {name}: {what}");
        }
    }
    forget(&kept.home)?;
    Ok(true)
}

/// Remove the copy of the run `id`: whether there was one.
pub fn discard(id: &str) -> Res<bool> {
    let Some((_lock, home)) = locked(id)? else {
        return Ok(false);
    };
    // (also one that cannot be read any more)
    let told = Kept::of(&home, None).map_or_else(|e| e, |kept| kept.told());
    give_up(&home).map_err(|e| format!("nothing was discarded: {e}"))?;
    forget(&home)?;
    println!("discarded {told}");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    struct Case {
        _dir: tempfile::TempDir,
        work: PathBuf,
        copy: PathBuf,
        home: PathBuf,
    }

    /// A workspace with a file `same`, `old`, `gone`, `dir/in`, a link and a tool.
    fn case() -> Case {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (work, home) = (root.join("work"), root.join("1.files"));
        std::fs::create_dir_all(work.join("dir")).unwrap();
        for name in ["same", "old", "gone", "dir/in", "tool"] {
            std::fs::write(work.join(name), "old").unwrap();
        }
        std::fs::set_permissions(work.join("tool"), Permissions::from_mode(0o755)).unwrap();
        symlink("same", work.join("link")).unwrap();
        copy(&work, &home, &BTreeSet::new()).unwrap();
        let copy = tree_of(&home);
        begin(&home, &work, &tree::look(&copy, false, None).tree).unwrap();
        Case {
            _dir: dir,
            work,
            copy,
            home,
        }
    }

    /// Wait until the last lock is gone: a program that another test starts has a copy
    /// of it until its exec.
    fn unlocked(dir: &Path) {
        if let Ok(dir) = File::open(dir) {
            rustix::fs::flock(&dir, FlockOperation::LockExclusive).unwrap();
            rustix::fs::flock(&dir, FlockOperation::Unlock).unwrap();
        }
    }

    impl Case {
        fn keep(&self) -> Res<()> {
            unlocked(&self.work);
            Kept::of(&self.home, None)?.keep()
        }
        fn staged(&self) -> usize {
            let names = std::fs::read_dir(&self.work).unwrap();
            let names = names.map(|e| e.unwrap().file_name().into_string().unwrap());
            names.filter(|n| n.starts_with(".velarx-agent-")).count()
        }
        /// As if a keep with this stage was stopped.
        fn began(&self, stage: &str) {
            let began = Began {
                stage: stage.into(),
                ..Began::default()
            };
            let text = serde_json::to_vec(&began).unwrap();
            write_whole(&self.home.join("applying.json"), &text).unwrap();
        }
        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.work.join(name)).unwrap()
        }
        fn same(&self) -> bool {
            tree::look(&self.work, false, None).tree == tree::look(&self.copy, false, None).tree
        }
    }

    #[test]
    fn a_copy_is_the_same_and_goes_when_nothing_changed() {
        let c = case();
        assert!(c.same());
        let time = |p: &Path| p.join("old").metadata().unwrap().modified().unwrap();
        assert_eq!(time(&c.work), time(&c.copy));
        settle(&c.home).unwrap();
        assert!(!c.home.exists());
    }

    #[test]
    fn what_the_agent_changed_is_kept_and_nothing_else() {
        let c = case();
        std::fs::write(c.copy.join("old"), "new").unwrap();
        std::fs::remove_file(c.copy.join("gone")).unwrap();
        std::fs::create_dir_all(c.copy.join("a/b")).unwrap();
        std::fs::write(c.copy.join("a/b/\u{1b}[31m\\x"), "deep").unwrap();
        std::fs::set_permissions(c.copy.join("a/b"), Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(c.copy.join("tool"), Permissions::from_mode(0o4711)).unwrap();
        std::fs::remove_file(c.copy.join("link")).unwrap();
        symlink("/etc/passwd", c.copy.join("link")).unwrap();
        // (a directory in place of a file, and the other way round)
        std::fs::remove_file(c.copy.join("same")).unwrap();
        std::fs::create_dir(c.copy.join("same")).unwrap();
        std::fs::write(c.copy.join("same/x"), "x").unwrap();
        std::fs::remove_dir_all(c.copy.join("dir")).unwrap();
        std::fs::write(c.copy.join("dir"), "file").unwrap();
        // (as after each run)
        tree::tidy(&c.copy);
        settle(&c.home).unwrap();
        c.keep().unwrap();
        assert!(c.same());
        assert_eq!(
            c.work.join("tool").metadata().unwrap().mode() & 0o7777,
            0o711
        );
        assert_eq!(c.staged(), 0);
        // (a second time there is nothing to do)
        c.keep().unwrap();
        let open = Permissions::from_mode(0o755);
        std::fs::set_permissions(c.work.join("a/b"), open).unwrap();
    }

    #[test]
    fn what_the_user_changed_meanwhile_is_never_lost() {
        type Change = fn(&Path);
        let agent: Change = |c| {
            std::fs::write(c.join("old"), "agent").unwrap();
            std::fs::remove_dir_all(c.join("dir")).unwrap();
            std::fs::write(c.join("new"), "agent").unwrap();
        };
        let clashes: [(&str, Change); 5] = [
            ("/old", |w| std::fs::write(w.join("old"), "user").unwrap()),
            ("/old", |w| std::fs::remove_file(w.join("old")).unwrap()),
            ("/dir/in", |w| {
                std::fs::write(w.join("dir/in"), "user").unwrap()
            }),
            ("/dir/mine", |w| {
                std::fs::write(w.join("dir/mine"), "user").unwrap()
            }),
            ("/new", |w| std::fs::write(w.join("new"), "user").unwrap()),
        ];
        for (name, user) in clashes {
            let c = case();
            agent(&c.copy);
            user(&c.work);
            let was = tree::look(&c.work, false, None).tree;
            let why = c.keep().unwrap_err();
            assert!(why.contains(&format!("written: {name} (")), "{why}");
            assert_eq!(tree::look(&c.work, false, None).tree, was, "{name}");
        }
        let c = case();
        agent(&c.copy);
        std::fs::write(c.work.join("same"), "user").unwrap();
        c.keep().unwrap();
        assert_eq!(c.read("same") + &c.read("old"), "useragent");
    }

    #[test]
    fn a_copy_that_is_partly_removed_deletes_nothing() {
        let c = case();
        std::fs::write(c.copy.join("old"), "agent").unwrap();
        // (what `forget` does first, and was stopped)
        std::fs::remove_file(about_of(&c.home)).unwrap();
        std::fs::remove_file(c.copy.join("gone")).unwrap();
        assert!(!waits(&c.home));
        assert!(c.keep().is_err());
        assert_eq!(c.read("gone"), "old");
        // (and a removal that fails leaves none that waits)
        let c = case();
        let closed = c.copy.join("dir");
        std::fs::set_permissions(&closed, Permissions::from_mode(0o0)).unwrap();
        forget(&c.home).unwrap();
        assert!(!c.home.exists());
    }

    #[test]
    fn what_changed_is_named() {
        let c = case();
        for (name, text) in [
            ("old", "new"),
            ("made/deep/a", "x"),
            ("made/b\u{202e}\n\"", "x"),
            (".git/hooks/x", "x"),
            (".a/.git/x", "x"),
            (".gitignore", "x"),
        ] {
            std::fs::create_dir_all(c.copy.join(name).parent().unwrap()).unwrap();
            std::fs::write(c.copy.join(name), text).unwrap();
        }
        std::fs::remove_file(c.copy.join("gone")).unwrap();
        std::fs::remove_dir_all(c.copy.join("dir")).unwrap();
        std::fs::create_dir(c.copy.join("empty")).unwrap();
        let kept = Kept::of(&c.home, None).unwrap();
        assert_eq!(
            kept.sorted().told("1", false),
            r#"    changed: "old"
    deleted: "dir/in", "gone"
    new: ".gitignore", "empty", "made/b\u{202e}\n\"", "made/deep/a"
"#
        );
        let told = kept.told();
        let counts =
            ": 4 new, 1 changed, 2 deleted, and 5 in .git; git would run or obey: \".git/hooks/x\"";
        assert!(told.contains(counts), "{told}");

        for n in 0..30 {
            std::fs::write(c.copy.join(format!("many{n}")), "x").unwrap();
        }
        std::fs::set_permissions(&c.copy, Permissions::from_mode(0o711)).unwrap();
        let kept = Kept::of(&c.home, None).unwrap();
        let told = kept.sorted().told("1", false);
        assert!(
            told.contains(" and 14 MORE (velarx-agent held 1)\n"),
            "{told}"
        );
        assert!(told.starts_with("    changed: \".\", \"old\"\n"), "{told}");
        let told = kept.sorted().told("1", true);
        assert!(
            told.contains("\"many9\"") && !told.contains("MORE"),
            "{told}"
        );
        assert!(
            told.contains("    in .git: \".a/.git\", \".a/.git/x\""),
            "{told}"
        );

        let mut kept = kept;
        kept.changed.insert(REST.into(), format!("{MISSING}: full"));
        assert!(kept.sorted().told("1", false).contains("not recorded"));
    }

    #[test]
    fn a_copy_of_a_run_with_a_receipt_is_left_to_the_user() {
        let c = case();
        let receipt = c.home.with_extension("json");
        std::fs::write(&receipt, "").unwrap();
        let lock = lock(&c.home).unwrap();
        settle(&c.home).unwrap();
        drop(lock);
        for name in ["old", "gone"] {
            std::fs::write(c.copy.join(name), "old").unwrap();
        }
        settle(&c.home).unwrap();
        assert!(waits(&c.home));
    }

    /// As if the machine was started again since.
    fn restart(home: &Path) {
        let mut about = About::of(home).unwrap();
        about.boot = about.boot.map(|_| "another".into());
        tell(home, &about).unwrap();
    }

    #[test]
    fn a_copy_that_was_not_on_the_disk_at_a_restart_is_not_kept() {
        let c = case();
        std::fs::write(c.copy.join("old"), "").unwrap();
        restart(&c.home);
        settle(&c.home).unwrap();
        assert!(c.keep().unwrap_err().contains("may be empty"));
        assert_eq!(std::fs::read(c.work.join("old")).unwrap(), b"old");
        assert!(waits(&c.home));
    }

    #[test]
    fn a_copy_that_does_not_say_that_it_is_on_the_disk_is_not_kept() {
        let c = case();
        std::fs::write(c.copy.join("old"), "").unwrap();
        let about = About::of(&c.home).unwrap();
        let old = serde_json::json!({"workspace": about.workspace, "before": about.before});
        std::fs::write(about_of(&c.home), old.to_string()).unwrap();
        assert!(c.keep().unwrap_err().contains("boot"));
        assert_eq!(std::fs::read(c.work.join("old")).unwrap(), b"old");
    }

    #[test]
    fn a_copy_that_was_saved_is_kept_after_a_restart() {
        for (by_the_run, receipt) in [(true, true), (false, false), (false, true)] {
            let c = case();
            if receipt {
                std::fs::write(c.home.with_extension("json"), "").unwrap();
            }
            std::fs::write(c.copy.join("old"), "new").unwrap();
            match by_the_run {
                true => assert!(ended(&c.home, &tree::look(&c.copy, true, None))
                    .unwrap()
                    .is_some()),
                false => settle(&c.home).unwrap(),
            }
            restart(&c.home);
            c.keep().unwrap();
            assert_eq!(std::fs::read(c.work.join("old")).unwrap(), b"new");
        }
    }

    #[test]
    fn a_keep_that_was_stopped_goes_on() {
        let c = case();
        std::fs::remove_dir_all(c.copy.join("dir")).unwrap();
        std::fs::write(c.copy.join("dir"), "file").unwrap();
        std::fs::remove_file(c.copy.join("old")).unwrap();
        std::fs::create_dir_all(c.copy.join("old/deep")).unwrap();
        // (stopped when the old ones were gone, and one directory was made)
        std::fs::remove_dir_all(c.work.join("dir")).unwrap();
        std::fs::remove_file(c.work.join("old")).unwrap();
        std::fs::create_dir(c.work.join("old")).unwrap();
        std::fs::set_permissions(c.work.join("old"), Permissions::from_mode(0o700)).unwrap();
        assert!(c.keep().is_err(), "nobody began");
        std::fs::create_dir(c.work.join(".velarx-agent-ab")).unwrap();
        c.began(".velarx-agent-ab");
        c.keep().unwrap();
        assert!(c.same());
        assert_eq!(c.staged(), 0);
    }

    #[test]
    fn a_keep_that_was_stopped_is_given_up() {
        let c = case();
        let dir = c.work.join("dir");
        let set = |m| std::fs::set_permissions(&dir, Permissions::from_mode(m)).unwrap();
        let is = || dir.metadata().unwrap().mode() & 0o7777;
        let began = Began {
            stage: ".velarx-agent-ab".into(),
            opened: [("/dir".to_string(), "directory mode 0555".to_string())].into(),
        };
        let text = serde_json::to_vec(&began).unwrap();
        for (now, then) in [(0o700, 0o555), (0o750, 0o750)] {
            std::fs::create_dir(c.work.join(".velarx-agent-ab")).unwrap();
            write_whole(&c.home.join("applying.json"), &text).unwrap();
            set(now);
            unlocked(&c.work);
            let agent = at_work(&c.work).unwrap();
            assert!(give_up(&c.home).is_err());
            assert_eq!((c.staged(), is()), (1, now), "it can be tidied later");
            drop(agent);
            unlocked(&c.work);
            give_up(&c.home).unwrap();
            assert_eq!((c.staged(), is()), (0, then));
        }
        set(0o755);
        // (one that is gone keeps nobody from discarding)
        std::fs::remove_dir_all(&c.work).unwrap();
        give_up(&c.home).unwrap();
    }

    #[test]
    fn a_file_that_is_saved_during_a_keep_is_not_lost() {
        let c = case();
        std::fs::write(c.copy.join("old"), "agent").unwrap();
        let kept = Kept::of(&c.home, None).unwrap();
        let first = tree::look(&c.work, false, None);
        let todo = kept.todo(&first.tree, None).unwrap();
        std::fs::write(c.work.join("same"), "user").unwrap();
        kept.still(&first, &todo).unwrap();
        std::fs::write(c.work.join("old"), "user").unwrap();
        assert!(kept.still(&first, &todo).unwrap_err().contains("/old"));
    }

    #[test]
    fn a_keep_and_an_agent_do_not_change_a_workspace_at_once() {
        let c = case();
        std::fs::write(c.copy.join("old"), "agent").unwrap();
        let agent = at_work(&c.work).unwrap();
        let why = Kept::of(&c.home, None).unwrap().keep().unwrap_err();
        assert!(why.contains("an agent with in_place"), "{why}");
        drop(agent);
        c.keep().unwrap();
    }

    #[test]
    fn what_is_closed_is_not_taken_for_gone() {
        let c = case();
        let set = |p: &Path, m| std::fs::set_permissions(p, Permissions::from_mode(m)).unwrap();
        std::fs::remove_file(c.copy.join("dir/in")).unwrap();
        set(&c.work.join("dir"), 0);
        let why = c.keep().unwrap_err();
        set(&c.work.join("dir"), 0o755);
        assert!(why.contains("not all of the workspace"), "{why}");
        // (a file that the agent closed comes as it is)
        std::fs::write(c.copy.join("new"), "agent").unwrap();
        set(&c.copy.join("new"), 0);
        c.keep().unwrap();
        for new in [c.work.join("new"), c.copy.join("new")] {
            assert_eq!(new.metadata().unwrap().mode() & 0o7777, 0);
        }
        set(&c.work.join("new"), 0o600);
        assert_eq!(c.read("new"), "agent");
        assert!(!c.work.join("dir/in").exists());
    }

    #[test]
    fn a_keep_that_goes_on_takes_nothing_from_the_user() {
        // (what the user did since, to what the agent changed)
        let c = case();
        std::fs::write(c.copy.join("old"), "agent").unwrap();
        c.began(".velarx-agent-ab");
        std::fs::remove_file(c.work.join("old")).unwrap();
        assert!(c.keep().unwrap_err().contains("written: /old ("));
        let c = case();
        let mode = |m| std::fs::set_permissions(c.work.join("dir"), Permissions::from_mode(m));
        std::fs::set_permissions(c.copy.join("dir"), Permissions::from_mode(0o500)).unwrap();
        c.began(".velarx-agent-ab");
        mode(0o700).unwrap();
        assert!(c.keep().unwrap_err().contains("written: /dir ("));

        // (a record that is not all there, or names something else)
        let c = case();
        std::fs::write(c.copy.join("new"), "agent").unwrap();
        for text in ["", "{", "{}"] {
            std::fs::write(c.home.join("applying.json"), text).unwrap();
            assert!(c.keep().is_err(), "{text:?}");
        }
        for stage in [
            "",
            ".",
            "dir",
            ".velarx-agent-",
            ".velarx-agent-/..",
            "../work",
        ] {
            c.began(stage);
            assert!(c.keep().is_err(), "{stage:?}");
            assert_eq!(c.read("dir/in") + &c.read("same"), "oldold");
        }
    }

    #[test]
    fn a_closed_directory_is_closed_again_after_a_keep_that_was_stopped() {
        let c = case();
        let set = |p: &Path, m| std::fs::set_permissions(p, Permissions::from_mode(m)).unwrap();
        std::fs::write(c.copy.join("dir/new"), "x").unwrap();
        let mut about: About =
            serde_json::from_slice(&std::fs::read(about_of(&c.home)).unwrap()).unwrap();
        (about.before).insert("/dir".into(), "directory mode 0555".into());
        write_whole(&about_of(&c.home), &serde_json::to_vec(&about).unwrap()).unwrap();
        set(&c.copy.join("dir"), 0o555);
        // (stopped while it was open)
        set(&c.work.join("dir"), 0o700);
        let began = Began {
            stage: ".velarx-agent-ab".into(),
            opened: [("/dir".into(), "directory mode 0555".into())].into(),
        };
        let mark = c.home.join("applying.json");
        write_whole(&mark, &serde_json::to_vec(&began).unwrap()).unwrap();
        c.keep().unwrap();
        assert_eq!(c.read("dir/new"), "x");
        assert_eq!(c.work.join("dir").metadata().unwrap().mode() & 0o777, 0o555);
        set(&c.work.join("dir"), 0o755);
        set(&c.copy.join("dir"), 0o755);
    }

    #[test]
    fn a_mode_that_the_user_gave_after_a_keep_was_stopped_stays() {
        let c = case();
        let set = |p: &Path, m| std::fs::set_permissions(p, Permissions::from_mode(m)).unwrap();
        std::fs::write(c.copy.join("dir/new"), "x").unwrap();
        let began = Began {
            stage: ".velarx-agent-ab".into(),
            opened: [("/dir".into(), "directory mode 0555".into())].into(),
        };
        let mark = c.home.join("applying.json");
        write_whole(&mark, &serde_json::to_vec(&began).unwrap()).unwrap();
        set(&c.work.join("dir"), 0o750);
        c.keep().unwrap();
        assert_eq!(c.read("dir/new"), "x");
        assert_eq!(c.work.join("dir").metadata().unwrap().mode() & 0o777, 0o750);
    }

    #[test]
    fn a_new_mode_of_a_closed_directory_stays_when_it_is_kept_again() {
        let c = case();
        let set = |p: &Path, m| std::fs::set_permissions(p, Permissions::from_mode(m)).unwrap();
        std::fs::write(c.copy.join("dir/new"), "x").unwrap();
        let mut about: About =
            serde_json::from_slice(&std::fs::read(about_of(&c.home)).unwrap()).unwrap();
        (about.before).insert("/dir".into(), "directory mode 0555".into());
        write_whole(&about_of(&c.home), &serde_json::to_vec(&about).unwrap()).unwrap();
        set(&c.copy.join("dir"), 0o755);
        set(&c.work.join("dir"), 0o555);
        // (the second time as after one that was stopped at its end)
        for _ in 0..2 {
            c.keep().unwrap();
            assert!(c.home.join("applying.json").exists());
            assert_eq!(c.read("dir/new"), "x");
            assert_eq!(c.work.join("dir").metadata().unwrap().mode() & 0o777, 0o755);
        }
    }

    #[test]
    fn modes_of_the_user_stay_and_none_opens_to_others() {
        let set = |p: PathBuf, m| std::fs::set_permissions(p, Permissions::from_mode(m)).unwrap();
        let mode = |p: PathBuf| p.metadata().unwrap().mode() & 0o7777;
        let c = case();
        set(c.copy.clone(), 0o777);
        set(c.copy.join("dir"), 0o777);
        std::fs::write(c.copy.join("new"), "x").unwrap();
        set(c.copy.join("new"), 0o6666);
        let was = (mode(c.work.clone()), mode(c.work.join("dir")));
        c.keep().unwrap();
        assert_eq!((mode(c.work.clone()), mode(c.work.join("dir"))), was);
        assert_eq!(mode(c.work.join("new")), 0o644);

        let c = case();
        set(c.copy.join("dir"), 0o500);
        set(c.work.join("dir"), 0o700);
        assert!(c.keep().unwrap_err().contains("written: /dir ("));

        // (a closed directory of the user's is written to, and closed again)
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().canonicalize().unwrap().join("work");
        std::fs::create_dir_all(work.join("dir")).unwrap();
        set(work.join("dir"), 0o555);
        let home = work.with_file_name("1.files");
        copy(&work, &home, &BTreeSet::new()).unwrap();
        let tree = tree_of(&home);
        begin(&home, &work, &tree::look(&tree, false, None).tree).unwrap();
        set(tree.join("dir"), 0o755);
        std::fs::write(tree.join("dir/new"), "x").unwrap();
        set(tree.join("dir"), 0o555);
        Kept::of(&home, None).unwrap().keep().unwrap();
        assert!(work.join("dir/new").exists());
        assert_eq!(mode(work.join("dir")), 0o555);
        set(work.join("dir"), 0o755);
        set(tree.join("dir"), 0o755);
    }

    #[test]
    fn a_copy_is_one_command_s_at_a_time() {
        let c = case();
        let first = lock(&c.home).unwrap();
        assert!(first.is_some());
        assert!(lock(&c.home).is_err());
        settle(&c.home).unwrap();
        assert!(c.home.exists(), "it is in use");
        drop(first);
        unlocked(&c.home);
        settle(&c.home).unwrap();
        assert!(lock(&c.home).unwrap().is_none(), "it is gone");
    }

    /// A tree to make: a directory or a file with its mode, or a link.
    #[derive(Clone, Copy, PartialEq)]
    enum Node {
        Dir(u32),
        File(u8, u32),
        Link(u8),
    }

    struct Random(u64);
    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            // (xorshift)
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        fn change(&mut self, nodes: &mut BTreeMap<&'static str, Node>) {
            let names = ["a", "b", "d", "d/x", "d/y", "d/e", "d/e/z", "f", "f/g"];
            let name = names[self.below(names.len() as u64) as usize];
            let node = match self.below(6) {
                0 | 1 => Some(Node::Dir([0o755, 0o700, 0o500][self.below(3) as usize])),
                2 | 3 => {
                    let mode = [0o644, 0o600, 0o755][self.below(3) as usize];
                    Some(Node::File(self.below(3) as u8, mode))
                }
                4 => Some(Node::Link(self.below(2) as u8)),
                _ => None,
            };
            let parent = Path::new(name).parent().unwrap().to_str().unwrap();
            if !parent.is_empty() && !matches!(nodes.get(parent), Some(Node::Dir(_))) {
                return;
            }
            if !matches!(node, Some(Node::Dir(_))) {
                let inside = format!("{name}/");
                nodes.retain(|n, _| !n.starts_with(&inside));
            }
            match node {
                Some(node) => nodes.insert(name, node),
                None => nodes.remove(name),
            };
        }
    }

    fn make(root: &Path, nodes: &BTreeMap<&'static str, Node>) {
        let mode = |name: &str, m| {
            std::fs::set_permissions(root.join(name), Permissions::from_mode(m)).unwrap()
        };
        std::fs::create_dir(root).unwrap();
        mode("", 0o755);
        for (name, node) in nodes {
            match node {
                Node::Dir(_) => std::fs::create_dir(root.join(name)).unwrap(),
                Node::File(text, m) => {
                    std::fs::write(root.join(name), [*text]).unwrap();
                    mode(name, *m);
                }
                Node::Link(to) => symlink(format!("../{to}"), root.join(name)).unwrap(),
            }
        }
        for (name, node) in nodes.iter().rev() {
            if let Node::Dir(m) = node {
                mode(name, *m);
            }
        }
    }

    #[test]
    fn any_changes_are_kept_in_full_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (mut random, mut kept, mut refused) = (Random(0x2545_f491_4f6c_dd1d), 0, 0);
        for round in 0..3000 {
            let (work, home) = (root.join("work"), root.join("1.files"));
            let mut before = BTreeMap::new();
            (0..12).for_each(|_| random.change(&mut before));
            let (mut agent, mut user) = (before.clone(), before.clone());
            (0..random.below(5)).for_each(|_| random.change(&mut agent));
            (0..random.below(6)).for_each(|_| random.change(&mut user));
            make(&work, &before);
            copy(&work, &home, &BTreeSet::new()).unwrap();
            let look = |dir: &Path| tree::look(dir, false, None).tree;
            let old = look(&work);
            begin(&home, &work, &old).unwrap();
            for (dir, nodes) in [(&work, &user), (&tree_of(&home), &agent)] {
                remove(dir).unwrap();
                make(dir, nodes);
            }
            let (mine, theirs) = (look(&work), look(&tree_of(&home)));
            let done = Kept::of(&home, None).unwrap().keep();
            let got = look(&work);
            if let Err(e) = done {
                assert_eq!(got, mine, "round {round}: {e}");
                assert!(mine != old, "round {round}: {e}");
                refused += 1;
            } else {
                let names: BTreeSet<_> = [&old, &mine, &theirs, &got]
                    .iter()
                    .flat_map(|t| t.keys())
                    .collect();
                for name in names {
                    let agents = theirs.get(name) != old.get(name);
                    // (a directory that both made is the user's)
                    let both = !old.contains_key(name) && is_dir(mine.get(name));
                    let want = if agents && !(both && is_dir(theirs.get(name))) {
                        theirs.get(name)
                    } else {
                        mine.get(name)
                    };
                    assert_eq!(got.get(name), want, "round {round}: {name}");
                }
                kept += 1;
            }
            remove(&work).unwrap();
            remove(&home).unwrap();
        }
        assert!(
            kept > 200 && refused > 200,
            "{kept} kept, {refused} refused"
        );
    }

    #[test]
    fn nothing_is_written_through_a_link() {
        let c = case();
        let out = c.home.with_file_name("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(c.copy.join("dir/new"), "agent").unwrap();
        std::fs::remove_dir_all(c.work.join("dir")).unwrap();
        symlink(&out, c.work.join("dir")).unwrap();
        assert!(c.keep().unwrap_err().contains("/dir"));
        let root = open_root(&c.work).unwrap();
        assert!(Spot::of(&root, "/dir/new").is_err());
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    }

    #[test]
    fn a_workspace_with_more_than_files_is_not_copied() {
        let c = case();
        let to = c.home.with_file_name("2.files");
        std::fs::set_permissions(c.work.join("tool"), Permissions::from_mode(0o4755)).unwrap();
        assert!(copy(&c.work, &to, &BTreeSet::new())
            .unwrap_err()
            .contains("/tool: a setuid"));
        settle(&to).unwrap();
        assert!(!to.exists());
        std::fs::remove_file(c.work.join("tool")).unwrap();
        let secret = c.home.with_file_name("secret");
        std::fs::write(&secret, "x").unwrap();
        std::fs::hard_link(&secret, c.work.join("tool")).unwrap();
        copy(&c.work, &to, &BTreeSet::new()).unwrap();
        remove(&to).unwrap();
        let is = secret.metadata().unwrap();
        let why = copy(&c.work, &to, &[(is.dev(), is.ino())].into()).unwrap_err();
        assert!(why.contains("/tool: a hard link to a file"), "{why}");
        remove(&to).unwrap();
        std::fs::remove_file(c.work.join("tool")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(c.work.join("s")).unwrap();
        assert!(copy(&c.work, &to, &BTreeSet::new())
            .unwrap_err()
            .contains("/s: a socket"));
    }

    #[test]
    fn what_git_would_run_is_named() {
        for (name, want) in [
            ("/.git/hooks/pre-commit", true),
            ("/.git/config", true),
            ("/.git/commondir", true),
            ("/sub/.git", true),
            ("/sub/.git/modules/x/config", true),
            ("/.git/objects/ab/cd", false),
            ("/hooks/x", false),
            ("/config", false),
        ] {
            assert_eq!(runs(name), want, "{name}");
        }
    }
}
