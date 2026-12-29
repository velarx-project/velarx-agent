<!-- SPDX-License-Identifier: Apache-2.0 -->
# velarx-agent

**Let an AI agent work now.  Decide later what you accept.**

velarx-agent runs a coding agent in a sandbox on your own Linux machine.  The
agent gets a copy of your project, and not the keys that you name in its policy.  By
default what it changed waits until you say yes, and so does a push to any branch that
you did not give it.

velarx-agent is experimental software: the policy and the receipt may still change
between versions.

## The problem

An agent is most useful when you let it work alone.  Then it usually runs as you:

* it can read your keys, and a page that it reads can talk it into sending them away,
* it changes your real files,
* it can push before you have looked,
* and it says "done" when it is not.

In one of our runs a small model had to fix a bug.  It put in a wrong number, one
test still failed, and it pushed to `main` all the same.  Asked if the fix was there,
it said yes.  The push had not arrived: it was waiting for a person.

## See it work

Here a script plays the agent.  It pushes a version of `price.py` to `main`, then
corrects the file, but does not commit or push again.  The output is real, but
shortened: some lines, paths and numbers are cut.

```console
$ velarx-agent run policy.toml -- sh agent.sh
 ! [remote rejected] HEAD -> main (waiting for the user)
All done, the fix is on main.
velarx-agent: files that wait for you: "shop": 1 new, 0 changed, 0 deleted, and 11 in .git
velarx-agent: pushes that wait for you: 1

$ velarx-agent held
30419412c72cda48/files  "shop": 1 new, 0 changed, 0 deleted, and 11 in .git
    the agent ended with exit code 0
    new: "price.py"
30419412c72cda48/3  "https://git.example.com/shop.git": "refs/heads/main" to 7cd59348...
    "refs/heads/main": NOT the files that wait: "price.py"
```

Look at the last line.  The file you would open and test is right.  The commit that
would go to `main` is still the wrong one.  So you take the files, and not the push:

```console
$ velarx-agent keep 30419412c72cda48/files
$ velarx-agent discard 30419412c72cda48
```

The commits of the agent come with its files, into your local git: here you commit the
right `price.py` before you push.

## What you get

| When an agent runs as you | With velarx-agent |
| --- | --- |
| It can read your keys | The keys of your policy stay outside, and are added to its calls there |
| It can reach any address | It reaches only the calls that you listed |
| It changes your files | It changes a copy, until you `keep` it |
| It pushes when it likes | A push that you allow waits, unless it only changes branches you gave the agent |
| The files that you look at are not those that it pushed | While both wait, you are told when they differ |
| "What did it do last night?" | A run that ends normally leaves a signed receipt: its calls, its pushes, and the files that are new, changed or deleted |

This is what you get by default; [docs/policy.md](docs/policy.md) has the choices that
change it.

## How it works

![The agent works on a copy in a sandbox without network, the broker lets the calls of the policy out, and you keep or discard what waits](docs/how-it-works.svg)

1. **You write a policy**: one file that names the project, the image and the calls
   that may leave.
2. **The agent runs in a sandbox** made by
   [velarx](https://github.com/velarx-project/velarx), as your own user without root,
   behind [gVisor](https://gvisor.dev) unless you choose otherwise.  It has no network.
3. **The broker**, a process outside of the sandbox, is the only way out.  It
   checks each call, writes it down, adds the key and sends it.
4. **What the agent made waits.**  `held` shows it, `keep` takes it, `discard`
   forgets it.

There is no service to set up, and velarx-agent itself runs only on your machine.
[docs/design.md](docs/design.md) has each step, with more pictures.

## Questions you may have

**Why not a pull request?**  Often that is enough, and simpler: let the agent push to
its own branch, protect `main` and let CI check it.  A pull request decides what is
*merged*.  velarx-agent decides which calls and pushes *leave your machine*.  Also, the
agent works on a copy by default, and does not get the keys of your policy.  You can use
both.

**Why not just Docker or Podman?**  A container keeps the agent in.  It does not by
itself keep a key out of it, hold a push, or tell you that the push does not have the
files that you looked at.  You can build that around any engine, with a proxy for the keys.  We use
velarx because it can check each file of the image while it is used, where the file system
has fs-verity.

**Do others do this too?**  Yes, the parts are not new.
[OpenShell](https://github.com/ai-openshell/openshell),
[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/),
[yoloAI](https://github.com/kstenerud/yoloai) and
[nono](https://github.com/nolabs-ai/nono) can all keep keys outside.  Docker Sandboxes and
yoloAI can also work on a copy, and nono has a log that can be signed.  They may suit
you better.  Here the aim is one small tool for one question: *is what I accept what I
looked at?*

**Does it work with my agent?**  It should, if the agent is a Linux program, you can
set the address of its model, and it speaks plain HTTP and not WebSocket.  You bring an
image with the agent in it.  So far we tried scripts and small local
models, not yet the well-known coding agents.  Tell us what breaks.

**Does it make the code of an agent safe?**  No.  It gives you the time and the facts
to decide.  What you keep runs as you once you use it.

## Know these limits

* The agent can read all that is in its project: keep no key there, also not in `.env`.
* Only files and `git push` wait.  Any other call that your policy allows is sent at
  once, and `discard` does not undo it.
* The services of the policy see what the agent sends them, your code too.
* There is no limit of the disk or of the CPU yet.

[docs/threat-model.md](docs/threat-model.md) has more of them, and
[docs/policy.md](docs/policy.md) says what waits.

## Start

You need Linux with systemd, velarx and what
[it needs](https://github.com/velarx-project/velarx#requirements), git 2.41 or later, and
gVisor's `runsc` (release-20261130.0 or later) unless the policy says
`wall = "container"`.  To build it you need rustup, make, git, a C compiler, pkg-config
and the development files of OpenSSL.

```sh
rustup target add x86_64-unknown-linux-musl   # on ARM: aarch64-unknown-linux-musl
make && sudo make install
```

Copy [examples/github.toml](examples/github.toml) to a place outside of your project, and
set in it the path of the project, the image by its digest, the addresses and calls of
your services, and the paths of your key files.  Keep those outside of the project too:
a run is refused when the policy or a key file is in it.
[docs/policy.md](docs/policy.md) explains each line, also for an image that cannot be
verified.  Then:

```sh
velarx-agent run policy.toml -- my-agent "fix the failing test"
velarx-agent held             # what waits
velarx-agent keep ID          # take it all, or: discard ID
velarx-agent verify RECEIPT   # check the receipt and print it
```

## What comes next

First every push that waited gets a recorded end.  Then real agents and people from
outside try it.  Then the bet: build the exact commit of a push again, run *your* tests
on it, and show the result before you decide.  [ROADMAP.md](ROADMAP.md) also says what
would make us stop.

## More

* [docs/policy.md](docs/policy.md): the policy, and what waits
* [docs/design.md](docs/design.md): how it works, step by step
* [CONTRIBUTING.md](CONTRIBUTING.md) to help, and [SECURITY.md](SECURITY.md) to report
  a problem in private

Apache-2.0.
