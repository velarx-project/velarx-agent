// SPDX-License-Identifier: Apache-2.0
//! Whether the files of a commit that waits to be pushed are the files of the
//! agent's copy: the user may have looked at, or tested, only the copy.
//!
//! The commit is read from the bytes that `keep` would send, on top of the
//! objects of the user's own repository.  The repository in the copy is the
//! agent's: nothing of it is read, neither its objects nor its settings.
use crate::{receipt, run, Res};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// How many seconds git may take for one step, and how many bytes of memory and of
/// one file: the agent made what it reads, and a few small trees can name billions
/// of files.
const LIMIT: &str = "60";
const MEMORY: &str = "--as=2147483648";
const FILE: &str = "--fsize=1073741824";
/// The most bytes of the `.gitignore` files of a commit.
const RULES: u64 = 16 << 20;

/// A repository of its own for the comparison, gone with it.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = velarx_base::tree::remove_dir_all_confined(&self.0);
    }
}

/// The names of the files that the commits of a push do not have as they are in
/// `copy`.  `push` has the pack from its byte `at` on.
pub struct Pushed<'a> {
    pub push: &'a Path,
    pub at: u64,
    /// The user's repository: what the pack is made on top of.
    pub workspace: &'a Path,
    pub copy: &'a Path,
    /// Where the scratch repository may be.
    pub home: &'a Path,
}

impl Pushed<'_> {
    /// For each of `commits`, which are of one push: some can be the same.
    pub fn differing<'c>(&self, commits: &[&'c str]) -> Res<BTreeMap<&'c str, Vec<OsString>>> {
        let objects = self.workspace.join(".git/objects");
        if !objects.is_dir() {
            return Err(match objects.parent().is_some_and(Path::is_file) {
                true => "the workspace is a linked git worktree or a submodule".into(),
                false => "the workspace is not a git repository".into(),
            });
        }
        let scratch = Scratch(self.home.join(format!("look-{}", receipt::random_id()?)));
        crate::private_dir(&scratch.0)?;
        let git = Git {
            dir: scratch.0.join("git"),
            copy: self.copy,
            sha256: commits.iter().any(|c| c.len() == 64),
        };
        let format = if git.sha256 { "sha256" } else { "sha1" };
        let format = format!("--object-format={format}");
        git.run(&["init", "-q", "--template=", &format], Stdio::null())?;
        let mut from = objects.as_os_str().as_bytes().to_vec();
        from.push(b'\n');
        let list = git.dir.join("objects/info");
        std::fs::create_dir_all(&list)
            .and_then(|()| std::fs::write(list.join("alternates"), from))
            .map_err(|e| format!("{}: {e}", list.display()))?;
        let pack = File::open(self.push).and_then(|mut f| {
            f.seek(SeekFrom::Start(self.at))?;
            Ok(f)
        });
        let pack = pack.map_err(|e| format!("{}: {e}", self.push.display()))?;
        git.run(&["index-pack", "--stdin", "--fix-thin"], pack.into())?;
        let mut found = BTreeMap::new();
        for commit in commits {
            if !found.contains_key(commit) {
                found.insert(*commit, git.differing(commit)?);
            }
        }
        Ok(found)
    }
}

fn words(out: &[u8]) -> impl Iterator<Item = &[u8]> {
    out.split(|b| *b == 0).filter(|n| !n.is_empty())
}

fn owned(name: &[u8]) -> OsString {
    OsStr::from_bytes(name).to_owned()
}

fn told(stderr: &[u8]) -> String {
    let said = String::from_utf8_lossy(stderr);
    format!("git: {:?}", said.lines().last().unwrap_or(""))
}

struct Git<'a> {
    dir: PathBuf,
    copy: &'a Path,
    sha256: bool,
}

impl Git<'_> {
    fn run(&self, args: &[&str], input: Stdio) -> Res<Vec<u8>> {
        // (the empty tree: no file of the agent says how files are compared)
        let nothing = match self.sha256 {
            false => "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            true => "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
        };
        let out = Command::new("prlimit")
            .args([MEMORY, FILE, "--core=0", "timeout", LIMIT, "git"])
            // (an option: a git that does not know it fails)
            .arg(format!("--attr-source={nothing}"))
            .args(["-c", "core.bigFileThreshold=16m", "-c", "pack.threads=1"])
            .args(["-c", "core.packedGitWindowSize=32m"])
            .args(["-c", "core.packedGitLimit=256m"])
            .args(args)
            .env_clear()
            .env("PATH", run::PATH)
            .env("LC_ALL", "C")
            .env("HOME", &self.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_DIR", &self.dir)
            .env("GIT_WORK_TREE", self.copy)
            .current_dir(self.copy)
            .stdin(input)
            .output()
            .map_err(|e| format!("git: {e}"))?;
        match out.status.code() {
            // (a directory that it cannot read is only a warning to git)
            Some(0) if !out.stderr.is_empty() => Err(told(&out.stderr)),
            // (1: check-ignore found none)
            Some(0) => Ok(out.stdout),
            Some(1) if args[0] == "check-ignore" => Ok(out.stdout),
            Some(124) => Err(format!("git took more than {LIMIT} seconds")),
            Some(127) => Err("there is no git".into()),
            _ => Err(told(&out.stderr)),
        }
    }

    fn differing(&self, commit: &str) -> Res<Vec<OsString>> {
        let tree = format!("{commit}^{{tree}}");
        self.run(&["read-tree", &tree], Stdio::null())?;
        let changed = [
            "diff",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--ignore-submodules=all",
        ];
        let mut names: Vec<_> = words(&self.run(&changed, Stdio::null())?)
            .map(owned)
            .collect();
        names.extend(self.submodules()?);
        names.extend(self.new_files(commit)?);
        names.sort_unstable();
        names.dedup();
        Ok(names)
    }

    /// The submodules of the commit that have files here: git would look for what
    /// they are in the agent's own repositories, so they count as other files.
    fn submodules(&self) -> Res<Vec<OsString>> {
        let all = self.run(&["ls-files", "--stage", "-z"], Stdio::null())?;
        let names = words(&all).filter_map(|entry| {
            let entry = entry.strip_prefix(b"160000 ")?;
            let tab = entry.iter().position(|b| *b == b'\t')?;
            Some(&entry[tab + 1..])
        });
        let full = names.filter(|name| {
            let name = Path::new(OsStr::from_bytes(name));
            let link = |dir: &Path| self.copy.join(dir).is_symlink();
            if name.ancestors().skip(1).any(link) {
                return true;
            }
            let path = self.copy.join(name);
            // (nothing, or an empty directory and no link to one, is what a clone has)
            match path.symlink_metadata() {
                Ok(m) if m.is_dir() => {
                    !std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_none())
                }
                Ok(_) => true,
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            }
        });
        Ok(full.map(owned).collect())
    }

    /// The files that are not in the commit, but those that a `.gitignore` of the
    /// commit names.  One that only the copy has does not count: it could hide others.
    fn new_files(&self, commit: &str) -> Res<Vec<OsString>> {
        let new = self.run(&["ls-files", "--others", "-z"], Stdio::null())?;
        if new.is_empty() {
            return Ok(Vec::new());
        }
        let glob = ":(glob)**/.gitignore";
        let sizes = ["ls-files", "-z", "--format=%(objectsize)", "--", glob];
        let mut size = 0u64;
        for n in words(&self.run(&sizes, Stdio::null())?) {
            let n = std::str::from_utf8(n).ok().and_then(|n| n.parse().ok());
            size = size.saturating_add(n.unwrap_or(u64::MAX));
        }
        if size > RULES {
            return Err("the .gitignore files of the commit are too large".into());
        }
        // (a directory with only these files of the commit in it)
        let rules = self.dir.with_file_name(format!("rules-{commit}"));
        crate::private_dir(&rules)?;
        let there = Git {
            dir: self.dir.clone(),
            copy: &rules,
            sha256: self.sha256,
        };
        let files = self.run(&["ls-files", "-z", "--", glob], Stdio::null())?;
        there.run(&["checkout-index", "--stdin", "-z"], self.input(&files)?)?;
        let check = ["check-ignore", "--stdin", "-z", "--no-index"];
        // (a name that starts with ":" would be a pattern)
        let paths: Vec<_> = words(&new).flat_map(|n| [b"./", n, b"\0"]).collect();
        let named = there.run(&check, self.input(&paths.concat())?)?;
        let named: BTreeSet<_> = (words(&named))
            .filter_map(|n| n.strip_prefix(b"./"))
            .collect();
        let new = words(&new).filter(|n| !named.contains(n));
        Ok(new.map(owned).collect())
    }

    fn input(&self, names: &[u8]) -> Res<Stdio> {
        let file = self.dir.join("names");
        let open = std::fs::write(&file, names).and_then(|()| File::open(&file));
        open.map(Stdio::from)
            .map_err(|e| format!("{}: {e}", file.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// git as the user, or as the agent, in `dir`
    fn git(dir: &Path, args: &[&str], input: &str) -> String {
        let file = dir.with_extension("in");
        std::fs::write(&file, input).unwrap();
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .stdin(File::open(file).unwrap())
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().into()
    }

    struct Case {
        dir: tempfile::TempDir,
        old: String,
    }

    impl Case {
        /// A repository of the user, and the agent's copy of it.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let work = dir.path().join("work");
            std::fs::create_dir(&work).unwrap();
            git(&work, &["init", "-q"], "");
            for (name, text) in [("a", "old"), ("b", "old"), (".gitignore", "built\n")] {
                std::fs::write(work.join(name), text).unwrap();
            }
            git(&work, &["add", "-A"], "");
            git(&work, &["commit", "-q", "-m", "first"], "");
            let old = git(&work, &["rev-parse", "HEAD"], "");
            let from = work.to_str().unwrap();
            let to = dir.path().join("copy");
            git(
                &work,
                &["clone", "-q", "--no-local", from, to.to_str().unwrap()],
                "",
            );
            Self { dir, old }
        }

        fn copy(&self) -> PathBuf {
            self.dir.path().join("copy")
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.copy().join(name), text).unwrap();
        }

        /// The agent commits all it has, and the pack of a push of that is saved.
        fn push(&self) -> String {
            let copy = self.copy();
            git(&copy, &["add", "-A"], "");
            git(
                &copy,
                &["commit", "-q", "--allow-empty", "-m", "agent's"],
                "",
            );
            self.push_what_is_there()
        }

        fn push_what_is_there(&self) -> String {
            let copy = self.copy();
            let new = git(&copy, &["rev-parse", "HEAD"], "");
            let base = self.dir.path().join("p");
            let refs = format!("{new}\n^{}\n", self.old);
            let args = ["pack-objects", "-q", "--revs", "--thin", "--stdout"];
            let file = self.dir.path().join("refs");
            std::fs::write(&file, refs).unwrap();
            let out = Command::new("git")
                .args(args)
                .current_dir(&copy)
                .stdin(File::open(file).unwrap())
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            std::fs::write(base, [b"list".as_slice(), &out.stdout].concat()).unwrap();
            new
        }

        fn differing(&self, commit: &str) -> Res<Vec<OsString>> {
            Ok(self.all_differing(&[commit])?.remove(commit).unwrap())
        }

        fn all_differing<'c>(&self, commits: &[&'c str]) -> Res<BTreeMap<&'c str, Vec<OsString>>> {
            let pushed = Pushed {
                push: &self.dir.path().join("p"),
                at: 4,
                workspace: &self.dir.path().join("work"),
                copy: &self.copy(),
                home: self.dir.path(),
            };
            let found = pushed.differing(commits);
            let left = std::fs::read_dir(self.dir.path()).unwrap();
            let left = left.filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("look-")
            });
            assert_eq!(left.count(), 0, "nothing of it is left");
            found
        }
    }

    #[test]
    fn a_commit_is_compared_with_the_files_of_the_copy() {
        let c = Case::new();
        c.write("a", "agent");
        let commit = c.push();
        c.write("built", "an ignored file");
        assert_eq!(c.differing(&commit).unwrap(), [""; 0]);
        // (of the same size)
        c.write("a", "other");
        assert_eq!(c.differing(&commit).unwrap(), ["a"]);
        c.write("a", "agent");
        c.write("new", "x");
        assert_eq!(c.differing(&commit).unwrap(), ["new"]);
        std::fs::remove_file(c.copy().join("new")).unwrap();
        std::fs::remove_file(c.copy().join("b")).unwrap();
        assert_eq!(c.differing(&commit).unwrap(), ["b"]);
        c.write("b", "old");
        let run = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(c.copy().join("b"), run).unwrap();
        assert_eq!(c.differing(&commit).unwrap(), ["b"]);
    }

    #[test]
    fn a_name_that_means_something_to_git_is_only_a_name() {
        let c = Case::new();
        c.write("a", "agent");
        let commit = c.push();
        for name in [":!ls", ":(top)x", "*", "-z", "built"] {
            c.write(name, "x");
        }
        let want = ["*", "-z", ":!ls", ":(top)x"];
        assert_eq!(c.differing(&commit).unwrap(), want);
    }

    #[test]
    fn a_push_can_name_a_commit_more_than_once() {
        let c = Case::new();
        c.write("a", "agent");
        let new = c.push();
        c.write("built", "an ignored file");
        let found = c.all_differing(&[&new, &c.old, &new, &c.old]).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[new.as_str()], [""; 0]);
        assert_eq!(found[c.old.as_str()], ["a"]);
    }

    #[test]
    fn names_that_are_no_text_are_not_mixed_up() {
        let c = Case::new();
        c.write("a", "agent");
        let commit = c.push();
        let names = [b"img-\xfe", b"img-\xff"].map(|n| owned(n));
        for name in &names {
            std::fs::write(c.copy().join(name), "x").unwrap();
        }
        let found = c.differing(&commit).unwrap();
        assert_eq!(found, names);
        assert_eq!(format!("{:?}", found[1]), r#""img-\xFF""#);
    }

    #[test]
    fn a_later_commit_shows_as_a_difference() {
        let c = Case::new();
        c.write("a", "first");
        let commit = c.push();
        c.write("a", "second");
        git(&c.copy(), &["commit", "-q", "-a", "-m", "later"], "");
        assert_eq!(c.differing(&commit).unwrap(), ["a"]);
    }

    #[test]
    fn the_repository_of_the_agent_has_no_say() {
        let c = Case::new();
        c.write("a", "sent");
        let commit = c.push();
        c.write("a", "seen");
        let ran = c.dir.path().join("ran");
        let command = format!("touch {}; cat", ran.display());
        for key in [
            "core.fsmonitor",
            "filter.x.clean",
            "diff.x.command",
            "diff.x.textconv",
        ] {
            git(&c.copy(), &["config", key, &command], "");
        }
        c.write(".gitattributes", "* filter=x diff=x\n");
        let blob = git(&c.copy(), &["hash-object", "-w", "a"], "");
        git(
            &c.copy(),
            &["update-index", "--cacheinfo", "100644", &blob, "a"],
            "",
        );
        std::fs::remove_file(&ran).ok();
        let found = c.differing(&commit).unwrap();
        assert_eq!(found, [".gitattributes", "a"]);
        assert!(!ran.exists(), "a command of the agent ran");
    }

    #[test]
    fn a_file_that_the_agent_ignores_is_not_hidden() {
        let c = Case::new();
        c.write("a", "agent");
        let commit = c.push();
        std::fs::create_dir_all(c.copy().join("built/deep")).unwrap();
        c.write("built/deep/.gitignore", "*");
        assert_eq!(c.differing(&commit).unwrap(), [""; 0], "of the commit");
        std::fs::create_dir(c.copy().join("dir")).unwrap();
        c.write("dir/.gitignore", "*");
        c.write("dir/test.py", "x");
        let both = ["dir/.gitignore", "dir/test.py"];
        assert_eq!(c.differing(&commit).unwrap(), both);
        std::fs::remove_dir_all(c.copy().join("dir")).unwrap();
        c.write(".gitignore", "built\ntest.py\n");
        c.write("test.py", "x");
        assert_eq!(c.differing(&commit).unwrap(), [".gitignore", "test.py"]);
    }

    #[test]
    fn a_commit_that_ignores_its_own_gitignore_hides_no_other_file() {
        let c = Case::new();
        for rules in [".*\n", ".gitignore\n", "*\n!*/\n!*.py\n"] {
            c.write(".gitignore", rules);
            git(&c.copy(), &["add", "-f", ".gitignore"], "");
            let commit = c.push();
            std::fs::create_dir(c.copy().join("tests")).unwrap();
            c.write("tests/.gitignore", "conftest.py");
            c.write("tests/conftest.py", "x");
            let found = c.differing(&commit).unwrap();
            assert_eq!(found, ["tests/conftest.py"], "{rules:?}");
            std::fs::remove_dir_all(c.copy().join("tests")).unwrap();
        }
    }

    #[test]
    fn a_directory_that_cannot_be_read_is_said() {
        let c = Case::new();
        c.write("a", "agent");
        let commit = c.push();
        let dir = c.copy().join("dir");
        std::fs::create_dir(&dir).unwrap();
        c.write("dir/run", "x");
        let mode = std::fs::Permissions::from_mode;
        std::fs::set_permissions(&dir, mode(0o111)).unwrap();
        let found = c.differing(&commit);
        std::fs::set_permissions(&dir, mode(0o755)).unwrap();
        assert!(found.unwrap_err().contains("could not open directory"));
    }

    #[test]
    fn a_directory_that_is_a_submodule_in_the_commit_is_not_the_same() {
        let c = Case::new();
        let entry = format!("160000,{},sub", c.old);
        git(
            &c.copy(),
            &["update-index", "--add", "--cacheinfo", &entry],
            "",
        );
        git(&c.copy(), &["commit", "-q", "-m", "sub"], "");
        let commit = c.push_what_is_there();
        std::fs::create_dir(c.copy().join("sub")).unwrap();
        assert_eq!(c.differing(&commit).unwrap(), [""; 0]);
        c.write("sub/run", "x");
        let found = c.differing(&commit).unwrap();
        assert!(found.contains(&"sub".into()), "{found:?}");
        std::fs::remove_dir_all(c.copy().join("sub")).unwrap();
        c.write("sub", "a file");
        assert_eq!(c.differing(&commit).unwrap(), ["sub"]);
        std::fs::remove_file(c.copy().join("sub")).unwrap();
        std::os::unix::fs::symlink("nowhere", c.copy().join("sub")).unwrap();
        assert_eq!(c.differing(&commit).unwrap(), ["sub"]);
    }

    #[test]
    fn a_submodule_is_not_looked_for_through_a_link() {
        let c = Case::new();
        let entry = format!("160000,{},in/sub", c.old);
        let add = ["update-index", "--add", "--cacheinfo", &entry];
        git(&c.copy(), &add, "");
        c.write(".gitignore", "built\nin\n");
        git(&c.copy(), &["add", ".gitignore"], "");
        git(&c.copy(), &["commit", "-q", "-m", "sub"], "");
        let commit = c.push_what_is_there();
        assert_eq!(c.differing(&commit).unwrap(), [""; 0]);
        std::os::unix::fs::symlink(c.dir.path(), c.copy().join("in")).unwrap();
        assert_eq!(c.differing(&commit).unwrap(), ["in/sub"]);
    }

    #[test]
    fn what_cannot_be_compared_is_said() {
        let c = Case::new();
        c.write("a", "agent");
        let commit = c.push();
        let wrong = "1".repeat(40);
        assert!(c.differing(&wrong).is_err());
        let p = c.dir.path().join("p");
        let whole = std::fs::read(&p).unwrap();
        std::fs::write(&p, &whole[..whole.len() - 9]).unwrap();
        assert!(c.differing(&commit).unwrap_err().starts_with("git: "));
        std::fs::remove_dir_all(c.dir.path().join("work/.git")).unwrap();
        assert!(c.differing(&commit).unwrap_err().contains("not a git"));
    }
}
