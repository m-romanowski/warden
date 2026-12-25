---
title: a macOS session runs as the user, and its processes are found by listing them
area: macos
kind: limit
target: 6.0
breaking: yes
size: L
needs: []
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

The plan of 6.0 and no task, the other `macos-session-accounts-*` files are its tasks. On macOS the payload runs as the
launching user, and a process that forks quickly can outlive `close()`, see [limits.md](../docs/limits.md). In 6.0
each session runs under a hidden account of its own that is used once. **The work lies in the branch
`feature/session-uid-4a`, which is not public yet. Whoever has it does `-branch-onto-release` and pushes the result.**

**What a user gets.** After `close()` no process of the session is left. A later session gets nothing through files or
access entries that an earlier one left. Files that only the user may read stay closed by the file system too.
**What it costs him.** An administrator installs for each user, else every launch on macOS is refused, and once more for
all of them when a program needs a newer helper. Files that a payload makes belong to a number without an account. HOME
and TMPDIR are the session's. Sessions at once are limited, to 5 where `kern.maxproc` is 4000 (calculated).
**What it does not promise.** Seatbelt stays the boundary between two live sessions of one user. The proxy's port
stays open to other programs. A Mac that takes its users from a company directory is refused.

## Where

On the branch: `docs/macos-session-pool.md`, the C sources in `warden-core/src/main/session-helper`, and an example of
every line between program and helper below `session-protocol-6` in the test resources.

- **Pool:** `/private/var/warden` with a slot for each session at once, users `_wsg<uid>`, groups `_wdn<uid>`.
- **History:** `/private/var/db/warden-session-identities` keeps every number ever given and outlives an uninstall.
- **Helper:** a setuid program that only launchers may start. `keep` leases a slot and lives as long as the session,
  `launch` drops to the session account and starts the payload, `reap` closes what a dead keeper left.
- **End of a session:** the helper fills the account's process limit, so the payload cannot fork any more, kills what
  is listed until two rounds are quiet, logs the account out and gives the slot a new account.
- **Tool:** `warden-pool-tool` installs and uninstalls. It stores no progress, each run looks again.

## Task

Finish the tasks in the order of their `needs`, `-branch-onto-release` first, `-group-credential` at any time. **Decided, not to be reopened without a
new fact:**

- The account is mandatory on macOS. An optional one leaves the gap on every Mac without the install.
- An account is used once. To clean one would need a search for entries that a payload can carry out of every place.
- One helper for all programs on a Mac. A protocol and a revision that only grows decide, not a digest of the build.
- The binaries are committed and attested, so root compiles nothing and a user installs the bytes that were tested.
- Only the payload is the adversary. The administrator and the user are trusted.

## Done when

The pages of `docs/` say what stands here. This file is deleted together with `macos-session-accounts-gates`.

## Rejected

- One group of the launcher for all grants: it opens a file of one session's grant to every other session.
- A helper compiled at install: other bytes on every Mac.
- An update in place: for a while it would write state that the installed release cannot read.
- `launchctl bootout` of `session/<n>` or `login/<n>`: macOS 26.6.2 refuses both, `user/<uid>` is enough (measured).
