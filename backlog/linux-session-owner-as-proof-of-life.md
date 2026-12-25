---
title: the policy helper proves that a session is dead by scanning, and keeps it where it cannot scan
area: linux
kind: limit
target: later
breaking: no
size: L
needs: []
checked: v5.0.0
---

## Fact

Before the policy helper removes the profiles of a session it has to know that no process of the session lives, because the denies of
a live payload would go with them. It finds out in up to five steps: the kernel's profile list, the session's lock, a scan of every
task on the machine with a canary process, the same scan through a `systemd` unit, and a recorded pid namespace. The steps and what bites are in
[linux-apparmor-policy.md](../docs/linux-apparmor-policy.md#when-an-unload-removes-a-sessions-profiles). What that costs:

- without the host's `systemd`, as in a container, a session started in another pid namespace is kept loaded
- every unload reads the label of every task of the machine
- between the load and the start of bwrap no process carries the label yet, so the scan proves nothing there. That window is stated on
  the page, together with who has to be trusted for it

## Where

`scripts/install-apparmor-policy.sh` (`load`, `unload`, `unload-initial`), `AppArmorSessionPolicy`, `SessionLivenessEnforcementTest`,
`PolicyHelperDecisionEnforcementTest`.

## Task

Work out one signal the kernel keeps in place of the scan. The idea to start from: a root process for each session, started before the load. It holds
a lock on a root-only file of the session and waits on pidfds of the session's init and of the outer bwrap. The init outlives every
member of its namespace, so a held lock means a live session, from every pid namespace, and the payload cannot touch it.

Points the design has to answer:

- who starts the process and what holds when it is killed or never starts. Without it nothing may count as dead
- how it gets the pidfds, since it starts before bwrap does
- one more root process for each session, and what `sudo` and an unprivileged container say to that
- the upgrade with live sessions of the older contract

It replaces code that holds today, so it needs a measured design and two independent attacks on it before any code. **The
maintainer accepts the root process for each session and the design**, no code before that.

## Done when

- The rows of `SessionLivenessEnforcementTest` pass with the scan removed, and a new row holds the time between the load and the start.
- An unload from another pid namespace without `systemd` reclaims a dead session and keeps a live one.
- Or no design held, and `linux-apparmor-policy.md` says which were tried and why the scan stays.
