// SPDX-License-Identifier: Apache-2.0
//! `velarx-agent run`: one agent in one sandbox, from its policy to its receipt.
use crate::{broker, files, now, place, policy, private_dir, push, receipt, tree, Res};
use place::Place;
use policy::{Policy, Wall};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::fs::FlockOperation;
use rustix::io::Errno;
use rustix::process::{pidfd_open, Pid, PidfdFlags};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::Metadata;
use std::io::ErrorKind::NotFound;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use velarx_sys::flock::flock_retrying;

/// What a run is started with.
pub struct Options {
    pub policy: PathBuf,
    pub command: Vec<String>,
    /// velarx's own options: where its store and its state are.
    pub root: Option<PathBuf>,
    pub runroot: Option<PathBuf>,
}

/// A program that is installed beside this one.
fn beside(name: &str) -> Res<PathBuf> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let program = me.with_file_name(name);
    if program.is_file() {
        Ok(program)
    } else {
        Err(format!("{} is missing", program.display()))
    }
}

/// Where the programs of the host are looked up: in no directory an agent, of
/// this run or of another, can write to.
pub(crate) const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\
                    :/run/wrappers/bin:/run/current-system/sw/bin";

/// The variables with a file that says which images may be pulled, or how.
const PULL: [&str; 6] = [
    "VELARX_SIGNATURE_POLICY",
    "VELARX_REGISTRIES_CONF",
    "REGISTRY_AUTH_FILE",
    "DOCKER_CONFIG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The environment of each program that is started, also by the broker: only
/// what is known to be needed. Others change what the policy says
/// (`VELARX_RUNTIME`, `PODMAN_USERNS`), or load code (`LD_PRELOAD`).
fn environment() -> Vec<(String, String)> {
    let proxies = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"];
    let known = |k: &str| {
        ["HOME", "USER", "LOGNAME", "LANG"].contains(&k)
            || PULL.contains(&k)
            || k.starts_with("XDG_")
            || k.starts_with("DBUS_")
            || proxies.contains(&k.to_ascii_lowercase().as_str())
    };
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| known(k))
        .chain([("PATH".into(), PATH.into())])
        .collect()
}

/// A program in a directory of the system.
fn installed(name: &str) -> Option<PathBuf> {
    std::env::split_paths(PATH)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// velarx: beside this program, or in a directory of the system.
fn velarx() -> Res<PathBuf> {
    beside("velarx")
        .ok()
        .or_else(|| installed("velarx"))
        .ok_or(format!("velarx is not beside velarx-agent or in {PATH}"))
}

/// Where gVisor is.
fn runsc(p: &Policy) -> Res<PathBuf> {
    let runsc = (p.runsc.clone())
        .or_else(|| installed("runsc"))
        .ok_or(format!(
            "gVisor's runsc is not in {PATH} (the policy can say where: runsc = PATH)"
        ))?;
    std::path::absolute(runsc).map_err(|e| e.to_string())
}

/// The first release of gVisor without the known ways out of it.
const GVISOR: (u32, u32) = (20261130, 0);

/// Whether `text`, what `runsc --version` says, names a release that is new enough.
fn new_enough(text: &str) -> Res<()> {
    let version = text.lines().next().unwrap_or("").trim();
    let release = version
        .rsplit_once("release-")
        .and_then(|(_, r)| r.split_once('.'))
        .and_then(|(day, n)| Some((day.parse().ok()?, n.parse().ok()?)));
    if release.is_some_and(|r: (u32, u32)| r >= GVISOR) {
        return Ok(());
    }
    let (day, n) = GVISOR;
    Err(format!(
        "gVisor is too old, or no release: {version:?} (needed: release-{day}.{n})"
    ))
}

/// Refuse a gVisor that others cannot reach: without DirectFS its kernel is a user
/// with no rights, which starts programs beside it.
fn reachable(runsc: &Path) -> Res<()> {
    let bad = |e: std::io::Error| format!("{}: {e}", runsc.display());
    let real = runsc.canonicalize().map_err(bad)?;
    for path in real.ancestors() {
        if path.metadata().map_err(bad)?.mode() & 0o001 == 0 {
            return Err(format!(
                "gVisor must be open to all users, and {} is not: install it in /usr/local/bin",
                path.display()
            ));
        }
    }
    Ok(())
}

fn run_dir() -> Res<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR is not set")?;
    let dir = Path::new(&base).join("velarx-agent");
    velarx_base::ipc::ensure_private_dir(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// What makes common tools take the way out: git asks for the address it was
/// given at the service's address in the sandbox, and pip has its index there.
fn tools(services: &[policy::Service]) -> Vec<(String, String)> {
    let mut out = vec![("VELARX_AGENT_URL".into(), policy::LOCAL.into())];
    for (i, s) in services.iter().enumerate() {
        let key = format!("url.{}.insteadOf", s.local());
        out.push((format!("GIT_CONFIG_KEY_{i}"), key));
        out.push((format!("GIT_CONFIG_VALUE_{i}"), format!("{}/", s.upstream)));
        if s.python_index {
            out.push(("PIP_INDEX_URL".into(), format!("{}simple/", s.local())));
        }
    }
    out.push(("GIT_CONFIG_COUNT".into(), services.len().to_string()));
    // (it would ask the index about pip itself)
    out.push(("PIP_DISABLE_PIP_VERSION_CHECK".into(), "1".into()));
    out
}

/// In the directory of a run: what it asked the broker for.
const ASK: &str = "ask.json";

/// Remove what is left of the runs that were killed together with their broker, for
/// one who has the lock of all runs. (Nothing of them runs: their sandboxes ended
/// with it.) Whether all of them are known to be gone.
fn sweep(dir: &Path) -> bool {
    let mut gone = true;
    for run in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if !run.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let file = run.path().join(ASK);
        match std::fs::read(&file).map(|text| serde_json::from_slice(&text)) {
            Ok(Ok(ask)) => {
                gone &= broker::clean(&ask, true);
            }
            // (its sandbox did not start)
            Err(e) if e.kind() == NotFound => drop(Clean(run.path())),
            // (of another version: the record of its calls is there)
            Ok(Err(e)) => eprintln!("velarx-agent: {}: {e}", file.display()),
            Err(e) => eprintln!("velarx-agent: {}: {e}", file.display()),
        }
    }
    gone
}

/// Remove what is left of killed runs, if no broker and no run is there to do it.
pub fn recover() -> Res<()> {
    let dir = run_dir()?;
    let socket = dir.join("control.sock");
    let lock = velarx_base::ipc::lock_beside(&socket).map_err(|e| e.to_string())?;
    flock_retrying(&lock, FlockOperation::LockExclusive).map_err(|e| e.to_string())?;
    if UnixStream::connect(&socket).is_ok() {
        return Ok(());
    }
    let runs = velarx_base::ipc::lock_beside(&dir.join("runs")).map_err(|e| e.to_string())?;
    if rustix::fs::flock(&runs, FlockOperation::NonBlockingLockExclusive).is_ok() {
        sweep(&dir);
    }
    Ok(())
}

/// Whether the sandbox of the run `id` may still be there: nothing says that it is
/// gone, and the run has no receipt.
pub fn may_go_on(id: &str) -> Res<bool> {
    let receipt = receipt::receipts_dir()?.join(format!("{id}.json"));
    let dir = run_dir()?.join(id);
    Ok(dir.exists() && !dir.join(broker::GONE).exists() && !receipt.exists())
}

/// A connection to the broker, which is started when there is none, its unit, and
/// a lock to hold until this run is over.
fn broker(dir: &Path, env: &[(String, String)]) -> Res<(UnixStream, String, impl Sized)> {
    let socket = dir.join("control.sock");
    // (held until connected: one run starts it, and it does not leave now)
    let lock = velarx_base::ipc::lock_beside(&socket).map_err(|e| e.to_string())?;
    flock_retrying(&lock, FlockOperation::LockExclusive).map_err(|e| e.to_string())?;
    let runs = velarx_base::ipc::lock_beside(&dir.join("runs")).map_err(|e| e.to_string())?;
    let hold = |how| flock_retrying(&runs, how).map_err(|e| e.to_string());
    let name = dir.join("broker.unit");
    if let Ok(s) = UnixStream::connect(&socket) {
        hold(FlockOperation::LockShared)?;
        let unit = std::fs::read_to_string(&name).map_err(|e| format!("the broker: {e}"))?;
        return Ok((s, unit, runs));
    }
    // (a new broker does not know the runs of one that was killed: they stop their
    // sandboxes first)
    hold(FlockOperation::LockExclusive)?;
    if !sweep(dir) {
        return Err("the sandbox of an earlier run may still run".into());
    }
    let unit = format!("velarx-agent-broker-{}.service", receipt::random_id()?);
    std::fs::write(&name, &unit).map_err(|e| format!("{}: {e}", name.display()))?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let started = Command::new("systemd-run")
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .args(["--user", "--quiet", "--collect", "--service-type=notify"])
        .args(["--unit", &unit])
        .args(["-p", "LimitNOFILE=65536"])
        .args(["-p", "SyslogIdentifier=velarx-agent"])
        // (no SIGABRT: a core dump would have the secrets in it)
        .args(["-p", &format!("WatchdogSec={}", broker::HANGS.as_secs())])
        .args(["-p", "WatchdogSignal=SIGKILL"])
        .arg(me)
        .arg("serve")
        .arg(&socket)
        .status()
        .map_err(|e| format!("systemd-run: {e}"))?;
    if !started.success() {
        return Err("the broker does not start (journalctl --user -t velarx-agent)".into());
    }
    let s = UnixStream::connect(&socket).map_err(|e| format!("the broker: {e}"))?;
    hold(FlockOperation::LockShared)?;
    Ok((s, unit, runs))
}

fn velarx_config(dir: &Path, p: &Policy, runsc: Option<&Path>) -> Res<PathBuf> {
    let platform = if p.wall == Wall::GvisorKvm {
        "kvm"
    } else {
        "systrap"
    };
    let mut text = String::new();
    if let Some(runsc) = runsc {
        // No network but the socket; writes go to the layer of the container,
        // where the record finds them.
        text += &format!(
            "[server]\nruntime = \"runsc\"\n[runtimes.runsc]\npath = {runsc:?}\nargs = [\"--ignore-cgroups\", \
             \"--network=none\", \"--host-uds=open\", \"--overlay2=none\", \"--directfs=false\", \
             \"--platform={platform}\"]\n"
        );
    }
    if !p.allow_unverified {
        text += "[storage]\nverity_chain = \"require\"\n";
    }
    let file = dir.join("velarx.toml");
    std::fs::write(&file, text).map_err(|e| e.to_string())?;
    Ok(file)
}

/// Refuse a workspace that has one of `guards` in it, under any name, or that is
/// in one: the agent could read a secret there, or change what holds the next run.
fn apart(workspace: &Path, guards: &[PathBuf]) -> Res<Place> {
    let place = Place::of(workspace)?;
    for guard in guards {
        // (also each directory of its name: a link there could be changed)
        let names: Vec<_> = guard.ancestors().map(Place::of).collect::<Res<_>>()?;
        if names.iter().any(|n| n.is_in(&place)) || place.is_in(&names[0]) {
            return Err(format!(
                "the workspace {} has {} in it, or is in it: the agent must not reach that",
                workspace.display(),
                guard.display()
            ));
        }
    }
    Ok(place)
}

/// The files of `guards`, or in them, by their numbers: they have the same ones under
/// another name.
fn numbers(guards: &[PathBuf]) -> BTreeSet<(u64, u64)> {
    let inside = |dir: &Path| {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        entries.map(|e| e.path())
    };
    (guards.iter())
        .flat_map(|g| inside(g).chain([g.clone()]))
        .filter_map(|file| file.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| (m.dev(), m.ino()))
        .collect()
}

/// What the user is told of the pushes in the record of the calls.
fn pushes(calls: &Path) -> String {
    let [sent, unknown] = match receipt::pushed(calls) {
        Ok(refs) => refs.map(|refs| refs.join(", ")),
        Err(e) => return format!("velarx-agent: which pushes were sent is not known: {e}\n"),
    };
    let mut out = String::new();
    if !sent.is_empty() {
        out += &format!("velarx-agent: pushes sent already: {sent}\n");
    }
    if !unknown.is_empty() {
        out += &format!(
            "velarx-agent: pushes that may have been sent (look at the server): {unknown}\n"
        );
    }
    out
}

/// Refuse a workspace that others can enter: a setuid file the agent makes there
/// would run as this user for them. (The agent can open the workspace itself,
/// but nothing above it.)
fn closed(workspace: &Path) -> Res<()> {
    let (user, group) = (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    let shut = |dir: &Path| {
        // (a group is the user's alone where it has the user's number, as umask
        // takes it; with an ACL these bits are for others too)
        let acl = || rustix::fs::getxattr(dir, "system.posix_acl_access", &mut [0u8; 0]).is_ok();
        let open = |m: Metadata| {
            ![user, 0].contains(&m.uid())
                || m.mode() & 0o001 != 0
                || m.mode() & 0o010 != 0 && (m.gid() != group || group != user || acl())
        };
        dir.metadata().is_ok_and(|m| !open(m))
    };
    let nosuid = rustix::fs::statvfs(workspace)
        .is_ok_and(|s| s.f_flag.contains(rustix::fs::StatVfsMountFlags::NOSUID));
    if nosuid || workspace.ancestors().skip(1).any(shut) {
        return Ok(());
    }
    Err(format!(
        "other users of this machine can enter {}: move it into a directory that is yours only \
         (mode 700)",
        workspace.display()
    ))
}

/// Refuse a workspace that a link or another mount gives.
fn plain(dir: &Path) -> Res<()> {
    let real = dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    if real != dir {
        // (an earlier run may have made the link)
        return Err(format!(
            "the workspace {} is really {}: if that is the one you want, name it so",
            dir.display(),
            real.display()
        ));
    }
    let bad = |why: String| Err(format!("the workspace cannot be used: {why}"));
    if let Some(mount) = place::mount_below(dir)? {
        return bad(format!("{} is another mount", mount.display()));
    }
    Ok(())
}

/// The workspace as a run finds it, if a run may start in it.
fn look(dir: &Path) -> Res<tree::Look> {
    if let Some(name) = tree::linked(dir) {
        return Err(format!(
            "the workspace cannot be used: {name} is a hard link to a file outside of it \
             (replace it by a copy)"
        ));
    }
    let look = tree::look(dir, false, None);
    tree::may_start(&look.tree)?;
    Ok(look)
}

/// Run the command and write the receipt: the exit code of the command.
pub fn run(options: &Options) -> Res<i32> {
    if velarx_base::ids::rootful().map_err(|e| e.to_string())? {
        return Err("not as root: the sandbox is a rootless one".into());
    }
    let command = &options.command;
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", options.policy.display());
    let text = std::fs::read_to_string(&options.policy).map_err(|e| bad(&e))?;
    let mut p: Policy = toml::from_str(&text).map_err(|e| bad(&e))?;
    let pinned = ["@sha256:", "@sha512:"].iter().any(|d| p.image.contains(d));
    if !p.allow_tag && !pinned {
        return Err("the image is not named by its digest (or set allow_tag)".into());
    }
    if command.is_empty() {
        return Err("no command".into());
    }
    if !policy::is_size(&p.memory) {
        return Err(bad(&format!("memory is no size: {:?}", p.memory)));
    }
    if p.services.iter().filter(|s| s.python_index).count() > 1 {
        return Err("two services are the Python index".into());
    }
    let mut names: Vec<_> = p.services.iter().map(|s| &s.name).collect();
    names.sort();
    names.dedup();
    if names.len() != p.services.len() {
        return Err("two services have one name".into());
    }

    // (the broker has another current directory: only full paths go to it)
    for path in (p.services.iter_mut())
        .filter_map(|s| s.secret_file.as_mut())
        .chain(p.workspace.as_mut())
    {
        *path = std::path::absolute(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    }

    let velarx_program = velarx()?;
    let relay = beside("velarx-agent-relay")?;
    let env = environment();
    let runsc = match p.wall {
        Wall::Container => None,
        _ => Some(runsc(&p)?),
    };
    let mut place = None;
    let mut guarded = BTreeSet::new();
    if let Some(workspace) = &p.workspace {
        let policy = std::path::absolute(&options.policy).map_err(|e| e.to_string())?;
        let mut guards = vec![policy, velarx_program.clone(), relay.clone(), run_dir()?];
        let keys = receipt::key_dir()?;
        guards.extend([keys.join("key.pem"), keys, receipt::receipts_dir()?]);
        guards.extend(runsc.clone());
        // (the logins of registries, where no variable says where they are)
        guards.extend(std::env::var_os("HOME").map(|h| Path::new(&h).join(".docker")));
        guards.extend([receipt::key_dir()?, run_dir()?].map(|d| d.with_file_name("velarx")));
        for (name, value) in env.iter().filter(|(k, _)| PULL.contains(&k.as_str())) {
            // (one of them is a list, as PATH is)
            let files: Vec<_> = match name.as_str() {
                "SSL_CERT_DIR" => std::env::split_paths(value).collect(),
                _ => vec![value.into()],
            };
            for file in files.iter().filter(|f| !f.as_os_str().is_empty()) {
                guards.push(std::path::absolute(file).map_err(|e| e.to_string())?);
            }
        }
        guards.extend(p.services.iter().filter_map(|s| s.secret_file.clone()));
        let own = velarx_base::dirs::DefaultDirs::current().map_err(|e| e.to_string())?;
        for (dir, own) in [(&options.root, &own.data), (&options.runroot, &own.run)] {
            let dir = dir.as_ref().unwrap_or(own);
            guards.push(std::path::absolute(dir).map_err(|e| e.to_string())?);
        }
        let real = apart(workspace, &guards)?;
        guarded = numbers(&guards);
        place = Some(real);
    }

    // (only now: a program in the workspace would be the agent's)
    if let Some(runsc) = &runsc {
        let said = Command::new(runsc).env_clear().arg("--version").output();
        let said = said.map_err(|e| format!("{}: {e}", runsc.display()))?;
        new_enough(&String::from_utf8_lossy(&said.stdout))?;
        reachable(runsc)?;
    }

    // (first: what a run has made without this lock is removed)
    let (mut control, broker_unit, _alive) = broker(&run_dir()?, &env)?;
    let id = receipt::random_id()?;
    let dir = run_dir()?.join(&id);
    let inside = dir.join("in");
    private_dir(&inside)?;
    let clean = Clean(dir.clone());
    let calls = dir.join("calls.log");
    let home = match p.workspace.is_some() && !p.in_place {
        true => Some(files::home(&id)?),
        false => None,
    };
    // (what the agent changes)
    let work = home.as_deref().map(files::tree_of).or(p.workspace.clone());
    let config = velarx_config(&dir, &p, runsc.as_deref())?;
    let program = velarx_program.display().to_string();
    let mut velarx = vec![program, "--config".into(), config.display().to_string()];
    for (option, value) in [("--root", &options.root), ("--runroot", &options.runroot)] {
        if let Some(value) = value {
            let value = std::path::absolute(value).map_err(|e| e.to_string())?;
            velarx.extend([option.into(), value.display().to_string()]);
        }
    }
    let name = format!("agent-{id}");
    let unit = format!("velarx-agent-{id}.scope");
    let remove = velarx
        .iter()
        .cloned()
        .chain(["rm", "-f", "--ignore", "-t", "0", &name].map(String::from));
    let ask = broker::Ask {
        socket: inside.join("api.sock"),
        log: calls.clone(),
        services: p.services.clone(),
        remove: remove.collect(),
        env: env.clone(),
        scope: unit.clone(),
        inside: inside.clone(),
        keep: receipt::receipts_dir()?.join(format!("{id}.calls")),
        shelf: push::shelf(&id)?,
        workspace: work.clone(),
        place,
        alone: p.in_place,
        files: home.clone(),
        dir: dir.clone(),
    };
    let line = serde_json::to_string(&ask).map_err(|e| e.to_string())?;
    control
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let watched = control.try_clone().map_err(|e| e.to_string())?;
    let mut answers = BufReader::new(control.try_clone().map_err(|e| e.to_string())?);
    let mut hear = |want: &str| {
        let mut said = String::new();
        answers.read_line(&mut said).map_err(|e| e.to_string())?;
        if said.is_empty() {
            return Err("the broker ended".into());
        }
        if said.trim_end() != want {
            return Err(format!("the broker: {}", said.trim()));
        }
        Ok(())
    };
    hear("ok")?;
    // (from here on the broker cleans up, also when this process is killed)
    std::mem::forget(clean);

    let started = dir.join(ASK);
    std::fs::write(&started, &line).map_err(|e| format!("{}: {e}", started.display()))?;

    // (looked at now that no other run can change it)
    let held = Cell::new(None);
    let at_work = Cell::new(None);
    let before = match (&p.workspace, &home) {
        (Some(real), Some(home)) => {
            plain(real)?;
            files::copy(real, home, &guarded)?;
            held.set(files::lock(home)?);
            let before = tree::look(&files::tree_of(home), false, None);
            tree::may_start(&before.tree)?;
            files::begin(home, real, &before.tree)?;
            Some(before)
        }
        (Some(real), None) => {
            plain(real)?;
            closed(real)?;
            at_work.set(Some(files::at_work(real)?));
            Some(look(real)?)
        }
        _ => None,
    };

    // The limits hold for gVisor's own processes too: in it, the memory of the
    // agent is memory of the sentry.
    let mut scope = Command::new("systemd-run");
    scope.env_clear().envs(env.iter().map(|(k, v)| (k, v)));
    scope.args([
        "--user",
        "--scope",
        "--quiet",
        "--expand-environment=no",
        "--collect",
        "-p",
        "Delegate=yes",
        "-p",
        "MemorySwapMax=0",
        // (stopped only when its run is gone: nobody waits for it)
        "-p",
        "KillSignal=SIGKILL",
        // (without the broker the sandbox ends at once, whatever became of this)
        "-p",
        &format!("BindsTo={}", broker_unit),
        "-p",
        &format!("After={}", broker_unit),
        "--unit",
        &unit,
    ]);
    scope.args(["-p", &format!("MemoryMax={}", p.memory.to_uppercase())]);
    scope.args(["-p", &format!("TasksMax={}", p.pids), "--"]);
    let mut c = scope;
    c.args(&velarx);
    c.args([
        "run",
        "--name",
        &name,
        "--network",
        "none",
        "--cap-drop",
        "all",
        "--interactive",
        // (the proxy is for the pull; its address can have a password in it)
        "--http-proxy=false",
        // (in the layer of the container, where the record finds them)
        "--image-volume=mkdir",
        // This user, outside: the files it makes are the user's, and no user of
        // the image is kept from the workspace.
        "--user",
        "0:0",
    ]);
    // (all of the sandbox stays in the scope that has the limits)
    c.args(["--cgroups=split", "--no-monitor"]);
    c.args([
        "--security-opt",
        "no-new-privileges",
        "--security-opt",
        "label=disable",
    ]);
    for (name, value) in tools(&p.services) {
        c.arg("--env").arg(format!("{name}={value}"));
    }
    c.args(["--entrypoint", "/run/velarx-agent-relay"]);
    c.arg(bind(&inside, "/run/velarx-agent", "ro"));
    c.arg(bind(&relay, "/run/velarx-agent-relay", "ro"));
    if p.allow_unverified {
        c.args(["--security-opt", "verity=off"]);
    }
    if let Some(w) = &work {
        c.arg(bind(w, "/workspace", "rw"));
        c.args(["--workdir", "/workspace"]);
    }
    let started = now();
    let mut tell = |what: u8| control.write_all(&[what]).map_err(|e| e.to_string());
    // (nobody else would remove the sandbox then)
    let lost = |e: String| {
        eprint!("{}", pushes(&calls));
        drop(held.take());
        let what = match broker::clean(&ask, true) {
            true => "is stopped".into(),
            false => format!("may still run (stop {unit})"),
        };
        let files = match home.as_deref().is_some_and(files::waits) {
            true => ", its files wait for you (velarx-agent held)",
            false => "",
        };
        format!("{e}: the sandbox {what}, no receipt{files}")
    };
    tell(broker::STARTS).map_err(lost)?;
    let mut child = c
        .arg(&p.image)
        .args(command)
        .spawn()
        .map_err(|e| format!("velarx: {e}"))?;
    if !ends_first(&child, &watched).map_err(|e| e.to_string())? {
        let _ = child.kill();
        let _ = child.wait();
        return Err(lost("the broker ended".into()));
    }
    let status = child.wait().map_err(|e| format!("velarx: {e}"))?;
    // (no more calls: the log is complete)
    tell(broker::ENDED)
        .and_then(|()| hear("done"))
        .map_err(lost)?;
    let pushed = pushes(&calls);
    // (killed itself, and the agent may go on: the broker ends and tidies it)
    let code = status.code().ok_or_else(|| {
        eprint!("{pushed}");
        "the sandbox was killed: no receipt"
    })?;
    let after = (work.as_deref()).map(|dir| tree::look(dir, true, before.as_ref()));

    let info = Command::new(&velarx[0])
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .args(&velarx[1..])
        .args(["container", "inspect", &name])
        .output()
        .map_err(|e| {
            eprint!("{pushed}");
            e.to_string()
        })?;
    // (without a receipt the broker keeps the record of the calls)
    let written = receipt::write(&receipt::Facts {
        id: &id,
        policy: &p,
        policy_text: &text,
        command,
        started,
        code,
        inspect: &info.stdout,
        calls: &calls,
        before: before.map(|look| look.tree),
        after: after.as_ref().map(|look| &look.tree),
    });
    let written = written.map_err(|e| {
        eprint!("{pushed}");
        format!("{e}: no receipt (velarx-agent held has what it left)")
    })?;
    let files = match (&home, &after) {
        (Some(home), Some(after)) => files::ended(home, after),
        _ => Ok(None),
    };
    drop(held.take());
    // (the broker may remove all of it now; the workspace is tidy)
    if tell(broker::TIDY).is_err() {
        broker::clean(&ask, false);
    }
    eprintln!("velarx-agent: receipt {}", written.display());
    eprint!("{pushed}");
    match files {
        Ok(None) => {}
        Ok(Some(told)) => eprintln!(
            "velarx-agent: files that wait for you: {told} (velarx-agent held, keep {id}, discard {id})"
        ),
        Err(e) => eprintln!("velarx-agent: the files that wait: {e}"),
    }
    match push::count(&id) {
        Ok(0) => {}
        Ok(n) => eprintln!(
            "velarx-agent: pushes that wait for you: {n} (velarx-agent held, keep {id}, discard {id})"
        ),
        Err(e) => eprintln!("velarx-agent: the pushes that wait: {e}"),
    }
    Ok(code)
}

/// Wait for the end of `child`, or of the broker (which says nothing meanwhile):
/// whether it was the child's.
fn ends_first(child: &Child, broker: &UnixStream) -> std::io::Result<bool> {
    let child = pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
    let mut ends = [
        PollFd::new(&child, PollFlags::IN),
        PollFd::new(broker, PollFlags::IN),
    ];
    while let Err(e) = poll(&mut ends, None) {
        if e != Errno::INTR {
            return Err(e.into());
        }
    }
    Ok(!ends[0].revents().is_empty())
}

/// The option for a file or a directory of the host, whatever its name has in it.
fn bind(from: &Path, to: &str, how: &str) -> String {
    let from = from.display().to_string().replace('"', "\"\"");
    format!("--mount=type=bind,\"src={from}\",dst={to},{how}")
}

struct Clean(PathBuf);
impl Drop for Clean {
    fn drop(&mut self) {
        let _ = velarx_base::tree::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gvisor_that_others_cannot_reach_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let runsc = dir.path().join("runsc");
        std::fs::write(&runsc, "").unwrap();
        let mode =
            |path: &Path, m| std::fs::set_permissions(path, PermissionsExt::from_mode(m)).unwrap();
        for (above, itself, good) in [
            (0o700, 0o755, false),
            (0o711, 0o700, false),
            (0o711, 0o755, true),
        ] {
            mode(&runsc, itself);
            mode(dir.path(), above);
            assert_eq!(reachable(&runsc).is_ok(), good, "{above:o} {itself:o}");
        }
    }

    #[test]
    fn an_old_gvisor_is_refused() {
        for good in ["20261130.0", "20261207.4", "20270104.0"] {
            let said = format!("runsc version release-{good}\nspec: 1.2.1\n");
            assert!(new_enough(&said).is_ok(), "{good}");
        }
        for bad in [
            "release-20261123.2",
            "release-20261130",
            "VERSION_MISSING",
            "",
        ] {
            let said = format!("runsc version {bad}\n");
            assert!(new_enough(&said).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_workspace_has_nothing_in_it_that_guards_a_run() {
        let dir = tempfile::tempdir().unwrap();
        let (work, other) = (dir.path().join("work"), dir.path().join("other"));
        for d in [&work, &other] {
            std::fs::create_dir(d).unwrap();
            std::fs::write(d.join("secret"), "x").unwrap();
        }
        // (a link that the agent could change, and one that leads to its files)
        std::os::unix::fs::symlink(other.join("secret"), work.join("link")).unwrap();
        std::os::unix::fs::symlink(work.join("secret"), other.join("link")).unwrap();
        assert!(apart(&work, &[other.join("secret")]).is_ok());
        for bad in [work.join("secret"), work.join("link"), other.join("link")] {
            assert!(
                apart(&work, std::slice::from_ref(&bad)).is_err(),
                "{}",
                bad.display()
            );
        }
        assert!(apart(dir.path(), std::slice::from_ref(&other)).is_err());
        assert!(apart(&other.join("sub"), std::slice::from_ref(&other)).is_err());
    }
}
