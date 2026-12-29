<!-- SPDX-License-Identifier: Apache-2.0 -->
# What it protects, and what it does not

The program in the sandbox is not trusted: it may be an agent that was talked
into something by a page it read.  Trusted are your user, the kernel (with
`wall = "container"`; gVisor stands before it otherwise), velarx, the policy and the services
it names.

It should not be able to read a secret of the policy, to reach an address the
policy does not name, to change a file of yours before you keep it, or to change
the receipt.

The agent can read all that is in its workspace, and send it to the services of
the policy.

## The workspace

The agent works in a copy.  `velarx-agent keep` brings what it changed into the
workspace, through no link, and writes nothing if you changed any of it too.  (It
looks again right before it writes; what an editor saves in that very moment can
still be lost.)
Look at it first: a program, a build file or a git hook that the agent wrote runs
as you once you use it.  Hooks and settings of git are named; others are not.

A workspace is refused when it cannot be recorded in full, has a socket, a
FIFO or a setuid file, or another file system is mounted in it; and when the
receipts or velarx's own store is in it, or a secret file, a login of a registry,
the policy, the key or gVisor, also as a hard link.

With `in_place = true` the agent changes the workspace itself.  It is then
refused also when another run uses it, or a copy of it, when a file in it is a hard link to
one outside (as `uv` and `pnpm` make them: a copy can stay), and when other users
can enter it, unless its file system is mounted `nosuid`.

## What it does not do

* What the agent writes to `/dev/shm`, to the few files velarx makes for a
  container (`/etc/hosts`) and, in gVisor, to `/tmp` is not in the receipt,
  which says so.
* A file made and deleted during the run is not in the receipt, and neither
  is code that an interpreter reads from a call.
* An answer that has the secret in it is stopped; one that has it encoded is
  not.
* The end of a streamed answer comes late, and with it the length of the secret
  shows; how much of a guess of the secret is right does not.
* The receipt does not say what became of a push that waits.
* That a push has the same files as the copy is a help to the user, not a proof
  that they are safe: the agent made both.
* An allowed service sees all that the agent sends it.
* There is no limit of the disk or of the CPU.
* SELinux does not separate the sandbox (`label=disable`).
* If the broker ends, or its main loop hangs for 30 seconds, each run whose
  command has not ended stops its own sandbox: no receipt, but the record of its
  calls is kept.  The service manager ends the sandbox also when that run was
  killed; the next run or `velarx-agent held` then removes what is left of it.
* It does not check that velarx is new enough.  A gVisor older than
  `release-20261130.0` is refused (there are known ways out of it), and later ones
  have fixes too: keep both up to date.
