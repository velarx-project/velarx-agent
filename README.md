<!-- SPDX-License-Identifier: Apache-2.0 -->
# velarx-agent

velarx-agent runs a coding agent in a sandbox on your own Linux machine, without
root.  The agent never gets the keys you name in its policy.  By default it works on a
copy of your project.  What it changed waits until you accept it, and so does a push to
any branch that you did not give it.

It is built on [velarx](https://github.com/velarx-project/velarx), a container engine
written in Rust.

velarx-agent is experimental software: the policy and the receipt may still change
between versions.

![The agent works on a copy in a sandbox without network, the broker lets the calls of the policy out, and you keep or discard what waits](docs/how-it-works.svg)

## Why velarx-agent?

An agent is most useful when it works alone, but then it usually runs as you: it can
read your keys, change your files and push before you have looked.

* **Keys stay outside.** The agent has no network.  A process outside of the sandbox,
  the broker, adds the keys to the calls that your policy allows, and refuses all
  others.
* **Your files stay yours.** The agent changes a copy.  `keep` brings its changes into
  your project, or nothing at all if you changed one of the same files.  (Only with
  `in_place = true` in the policy does it change the project itself.)
* **A push waits for you.** Only branches that you gave to the agent (`agent/**`) go
  through at once.
* **You see what you accept.** `held` tells you when the commit of a push does not have
  the files that you are looking at.
* **A signed receipt.** A run that ends normally records its calls, its pushes and the
  files that are new, changed or deleted.

The files of the copy and `git push` are all that waits: any other call that your policy
allows is sent at once.

## Quick start

[Install it](#building-and-installing), then copy
[examples/github.toml](examples/github.toml) to a place outside of your project and set
your project, image, services and key files in it:

```toml
image = "registry.example.com/agent@sha256:..."
workspace = "/home/me/project"

[[service]]
name = "github"
upstream = "https://github.com"
secret_file = "/home/me/.secrets/github"
secret_prefix = "Basic "   # the file has the base64 of x-access-token:TOKEN
allow = [
    "GET /me/project.git/info/refs?",
    "POST /me/project.git/git-upload-pack",
    "POST /me/project.git/git-receive-pack",
]
push = ["agent/**"]   # every other push waits for you
```

Keep the policy and the key files out of the project, or the run is refused.
[docs/policy.md](docs/policy.md) explains each line, also for an image that cannot be
verified.

Run your agent, look at what waits, and decide:

```sh
velarx-agent run policy.toml -- my-agent "fix the failing test"
velarx-agent held             # what waits
velarx-agent keep ID          # take it all
velarx-agent discard ID       # or forget it
velarx-agent verify RECEIPT   # check the receipt and print it
```

## Example

Here a script plays the agent.  It pushes a wrong `price.py` to `main`, then corrects
the file, but does not push again.  The output is real, but shortened:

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

The file is right, but the commit that would go to `main` is still the wrong one.  So
you take the files and not the push:

```console
$ velarx-agent keep 30419412c72cda48/files
$ velarx-agent discard 30419412c72cda48
```

## Limits

* The agent can read everything in its project: keep no key there, also not in `.env`.
* The services of the policy see what the agent sends them, your code too.
* What you keep runs as you once you use it: look at it first.
* There is no limit of the disk or of the CPU yet.
* It was tried with scripts and small local models, not yet with the well-known coding
  agents.  An agent has to be a Linux program that speaks plain HTTP to its model, at an
  address that you can set.

[docs/threat-model.md](docs/threat-model.md) has the rest.

## Other tools

* **A pull request** decides what is *merged*, velarx-agent what *leaves your machine*.
  If the agent may push to its own branch and `main` is protected, that is often enough.
  You can use both.
* **Docker or Podman** keep the agent in, but do not by themselves keep a key out, hold a
  push or compare it with your files.
* **[OpenShell](https://github.com/ai-openshell/openshell),
  [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/),
  [yoloAI](https://github.com/kstenerud/yoloai) and
  [nono](https://github.com/nolabs-ai/nono)** can keep keys outside too, and some of them
  work on a copy or write a log.  They may suit you better.

## Requirements

* Linux with systemd, and velarx with
  [what it needs](https://github.com/velarx-project/velarx#requirements)
* git 2.41 or later
* [gVisor](https://gvisor.dev)'s `runsc`, release-20261130.0 or later, unless the policy
  says `wall = "container"`

## Building and installing

You need rustup, `make`, `git`, a C compiler, `pkg-config` and the development files of
OpenSSL.

```sh
rustup target add x86_64-unknown-linux-musl   # on ARM: aarch64-unknown-linux-musl
make
sudo make install
```

`make help` lists all build and test targets.

## Documentation

* [docs/policy.md](docs/policy.md): each line of the policy, and what waits
* [docs/design.md](docs/design.md): how it works, step by step, with pictures
* [docs/threat-model.md](docs/threat-model.md): what it protects from, and what not
* [ROADMAP.md](ROADMAP.md): what comes next, and what would make us stop

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for building, testing and sending changes.
Contributions require the [Developer Certificate of
Origin](https://developercertificate.org/) (`git commit -s`).  Report a security problem
in private: [SECURITY.md](SECURITY.md).

## License

velarx-agent is licensed under the [Apache License, version 2.0](LICENSE).
