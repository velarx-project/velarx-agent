<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing

```sh
make fmt-check clippy test
make rustdoc-check check-docs
make test-e2e VELARX_BINDIR=DIR   # DIR has velarx, velarx-dir and velarx-monitor
```

The end to end tests need a kernel that velarx runs on rootless and a user
manager.  CI runs them in a Fedora virtual machine.  On one of your own, `tests/ci-e2e.sh
setup` installs what they need (with sudo), `tests/ci-e2e.sh velarx` builds
velarx, and `tests/ci-e2e.sh test` runs them.

`make fuzz` (cargo-fuzz and a C++ compiler) gives new inputs to what reads the
bytes of an agent, of a server or of a policy.  An input that breaks something goes to
fuzz/corpus with a name: the unit tests try it again.

`total-success` is the check that has to pass.  Every night CI also runs with
velarx's main, to see early what a new velarx breaks.

* One focused change per commit, which builds and passes the tests of its area.
  The message is `area: what, in plain words`, with the reason.
* Sign off each commit (`git commit -s`, the [DCO](https://developercertificate.org)).
* An SPDX line in every source file, no `unsafe`, no warnings.
* A change of what the sandbox can reach comes with a test of an agent that
  tries to get around it, and with its line in docs/threat-model.md.
* velarx is pinned to a commit in Cargo.toml.  Raise the pin in a commit of its own.
