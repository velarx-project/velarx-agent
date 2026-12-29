<!-- SPDX-License-Identifier: Apache-2.0 -->
## What and why

What was wrong or missing, and what the change does.

## Tests

What you ran and what passed, and what you could not test.

- [ ] `make fmt-check clippy rustdoc-check check-docs test`
- [ ] `make test-e2e VELARX_BINDIR=DIR`, or say that CI has to do it
- [ ] a fix has a test that fails without it

If the change touches one of these:

- [ ] what the sandbox can reach: a test of an agent that tries to get around it,
  and docs/threat-model.md
- [ ] what reads the bytes of an agent, of a server or of a policy: `make fuzz`
- [ ] what the user sees: docs/policy.md and the man page

Every commit is signed off (`git commit -s`).
