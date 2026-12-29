<!-- SPDX-License-Identifier: Apache-2.0 -->
# The policy

One TOML file says what a sandbox is and which calls may leave it.

```toml
# By digest, and verified down to each file (velarx's docs/STORAGE.md), unless
# allow_tag and allow_unverified say otherwise.
image = "registry.example.com/agent@sha256:..."
# "gvisor" (the default), "gvisorkvm" (with /dev/kvm) or "container", which
# shares the host's kernel.
wall = "gvisor"
# Where runsc is (release-20261130.0 or later), when it is in no directory of the
# system (/usr/local/bin, /usr/bin).  All users must be able to enter its directory.
#runsc = "/opt/gvisor/runsc"
# The one directory of the host whose files the agent gets, as /workspace.  It
# works in a copy, which waits for you.
workspace = "/home/me/project"
# The agent changes the directory itself, and nothing of that waits.
#in_place = true
memory = "1g"
# (gVisor's own threads count too: about 100 for a small script)
pids = 512

[[service]]
name = "github"
upstream = "https://github.com"
allow = [
    "GET /me/project.git/info/refs?",
    "POST /me/project.git/git-upload-pack",
    "POST /me/project.git/git-receive-pack",
]
# The branches a push may change at once; any other push waits for you.
push = ["agent/**"]

[[service]]
name = "model"
upstream = "https://api.example.com"
secret_file = "/home/me/.secrets/model"
secret_header = "authorization"
secret_prefix = "Bearer "
allow = ["POST /v1/messages"]
```

The agent is user 0 of the sandbox, with no capability: outside it is your own
user, and what the image keeps for another user is closed to it.  Of your
environment velarx gets only what it needs to find its store and to pull the
image (your proxy, `REGISTRY_AUTH_FILE`, `DOCKER_CONFIG`, `SSL_CERT_*`,
`VELARX_SIGNATURE_POLICY`, `VELARX_REGISTRIES_CONF`), and the agent none of it.
`PATH` is not used: programs of the host come from the directories of the system.

A rule is a method and a path: `*` is one segment, a last `**` the rest, and
a `?` at the end lets a query through.  What no rule allows is refused.  A
service gets a few request headers; `headers` names more.  `timeout` is how
many seconds an answer may take to begin (300).

When a service has a secret, the end of each answer, as long as the secret is, comes
only with what follows it or when the answer ends: until then it could be the
start of the secret.  A protocol that waits for a reply to one event of a stream
that stays open does not work then.  No answer passes that has the secret of any
service in it, or that is compressed although the call asks for one that is not.

In the sandbox a service is at `$VELARX_AGENT_URL/NAME/`.  `git` finds the
services by their own addresses (`git clone https://github.com/me/project.git`
works as it is), and `pip` uses the one that has `python_index = true`; the
links of that index to other services of the policy are rewritten.

## Files that wait

What the agent changed in its copy of the workspace waits when the run ends, also
when it was killed.

```sh
velarx-agent held             # what waits, of all runs, and how to compare it
velarx-agent held ID          # of one run, with the names of all files
velarx-agent keep ID/files    # bring it into the workspace
velarx-agent discard ID/files # or forget it
```

`held` says how the agent ended, names up to 20 files of each kind (changed, deleted,
new), and counts those in a `.git`.  An exit code of 0 is what the agent says, not that
the task is done.  Look for changed tests: an agent can make them pass that way.

`keep` changes only what the agent changed.  If you changed any of the same files
since the run began, it writes nothing and names them; the copy stays, to merge by
hand.  Sockets and devices are left out, and so are times, extended attributes,
setuid bits, and modes that would let others write.  A `keep` that is stopped half
way goes on when you give it again.  `keep ID` brings the files first and then sends the pushes.

When a run ends, its copy is written out to the disk.  If the machine is restarted
before that, also in the middle of a run, files in the copy may be empty: `held` says
so and `keep` refuses it.

The copy is in `ID.files` beside the receipts.  It takes no more room where the
file system can share it (btrfs, XFS) and is on the same one; elsewhere it is a
full copy, and a large workspace takes a while.  One of more than 4 GiB needs
`in_place`.

## Pushes that wait

A `git push` goes through at once when all it changes is branches that `push`
names, with the patterns of the rules.  Deleting one of them and a push with
force count as changes.  Any other push that a rule allows waits: one to another
branch or to a tag, one with options (`git push -o`, which can ask a server to
merge), and every push to a service without `push`.  git tells the agent that it
was rejected, `waiting for the user`.  A push that velarx-agent cannot read is
refused.

```sh
velarx-agent held         # what waits, and whether a push has the files that wait
velarx-agent keep ID      # take the files of a run and send its pushes
velarx-agent keep ID/N    # send only this push
velarx-agent discard ID   # or forget them all
```

A push has the files of its commit, and the agent may have gone on after it: what
you try in the copy may not be what is sent.  While the files of the run wait too,
`held` and `keep` say for each branch or tag whether its commit has the same files,
or name those that differ, or why they were not compared.  Both read the commit
that would be sent.  Look at `held` before you decide: `keep` says it again and
goes on without a question, whatever it says.  New files that a `.gitignore` of the
commit names do not count; a file of the commit always does.  Some differ that are the same to you: those of a submodule or of Git LFS,
those with other line ends, and new ones that only `.git/info/exclude` or a
`.gitignore` outside the commit names (`.pytest_cache`).  It reads every file: some
seconds for each push when there are tens of thousands.  It needs git 2.41 or
later, and the workspace must be the repository: a linked worktree (`git worktree
add`) has its `.git` elsewhere, so git does not work in the copy; use a clone.

`keep` sends what the agent sent, in order, and stops at the first that the
server refuses, as it does when the branch has changed since.  Of two pushes that
change a ref from the same commit only the later is sent, when it changes all
the refs of the other.  When the other has options (`git push -o`) that the later
has not, `keep` sends nothing until you name one of them.  `discard` undoes
nothing: a push that went through at once, and what it started on the server,
stays; the end of the run names what was sent, and what may have been.  What waits is in `ID.held` beside the
receipts, without the secret, up to 256 MiB for a run.

Only `git push` waits.  Every other call that a rule allows is sent at once: a
rule that lets the agent merge or publish over an API lets it do so without you.
