<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rules for coding agents

[docs/design.md](docs/design.md) says how it works, with pictures.
[CONTRIBUTING.md](CONTRIBUTING.md) has the rules for commits and holds for you
too.

## Commands

The Makefile is the entry point; `make help` lists the targets.

```sh
make fmt-check clippy test                # before each commit
cargo test --locked -p velarx-agent NAME  # the unit tests with NAME in theirs
make test-e2e VELARX_BINDIR=DIR           # the whole, in real sandboxes
make check-spdx check-dco BASE=origin/main
```

`make fuzz FUZZ=push` gives new inputs to one of the targets of `src/fuzzing.rs`.

## Where things are

| File | What it does |
| --- | --- |
| `src/main.rs` | the command line |
| `src/policy.rs` | reads the policy, and checks one call against it |
| `src/run.rs` | one run, from its policy to its receipt |
| `src/broker.rs` | the process with the secrets: checks, records and sends each call |
| `src/push.rs` | reads a `git push`, and keeps, sends or discards one that waits |
| `src/files.rs` | the copy of the workspace, and `keep` of its files |
| `src/compare.rs` | whether a push that waits has the files of the copy |
| `src/tree.rs` | what is in a directory that an agent wrote to |
| `src/place.rs` | where a path really is |
| `src/receipt.rs` | the signed record |
| `relay/` | a small program in the sandbox, not trusted |
| `src/fuzzing.rs`, `fuzz/` | what has to be true for any input, and the seeds |
| `tests/e2e/` | agents that try to get around all of it |

## What must stay true

All that the agent made is hostile: names, files, its git repository, requests.

* No secret of the policy gets into the sandbox, the record, a receipt, a message
  or what waits.
* What no rule of the policy allows is refused, and so are a call that cannot be
  recorded and a push that cannot be read.
* A path in the copy or the workspace is opened from its root, through no link.
* `keep` never writes over what the user changed, and can be given again after it
  was stopped at any point.
* What is not known is said, never left out: `NOT RECORDED`, "may have been sent".

[docs/threat-model.md](docs/threat-model.md) has the known limits of these.  A
change that makes one of them weaker needs a maintainer's yes first.

## Rules

* Keep it small: look for a helper in velarx-base before you write one, and ask
  before you add a dependency.
* No polling: wait for an event.  No comment that says what the code says.
* A fix comes with a test that fails without it.  Check that it does.
* What the user sees has changed: change docs/policy.md and the man page with it.
* No code for older versions of the policy or the receipt: there is no release yet.
* Never write something that looks like a real secret, also not in a test.
* Do not claim a test that did not run.
* Do not push or open a pull request without a person's yes.
