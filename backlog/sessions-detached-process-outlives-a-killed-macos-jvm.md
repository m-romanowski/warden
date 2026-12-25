---
title: on macOS a detached process of a killed JVM runs on until somebody launches again
area: sessions
kind: limit
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

When the launching JVM dies by `SIGKILL`, no Java code runs. The session's monitor, a `/usr/bin/perl` outside the sandbox,
notices the lost connection and kills the payload's process group. A process that left the group with `setsid` is not in it
and runs on, under its profile and without a proxy. The next launch of the same user finds it by the signature of its
session and kills it. When nobody launches again it runs until the machine is restarted.

*Measured* on macOS 26, December, three of three runs: the `setsid` child survived the `SIGKILL` of the JVM, a payload in
the group was ended at once, also one that ignores HUP, TERM and INT. *Stated* in
[macos-session-ownership.md](../docs/macos-session-ownership.md) as recovery by a later launch. On Linux the kernel ends
every process with the namespace.

## Where

- `macos-session-monitor.pl`, its `cleanup` after the launcher's side closed, and `MacOsProcessGroup`, which starts it
- The search and the kill in Java: `MacOsSessionReaper`, `MacOsSessionMembership`, `MacOsNativeProcessAccess`
- Rows that show the present behaviour: `MacOsLaunchKeeperEnforcementTest`, the rows whose names start with `k25b` and `k41p`

## Task

Look first how far `macos-session-accounts-launch` is. Its helper outlives the JVM and ends the session, so the accounts of
6.0 make this task void. Until then, find out whether something that outlives the JVM can do the search. Two candidates:

- The monitor does it after its group kill. It is a Perl script and would need the signature check, which goes through
  `libsandbox` and `libproc`.
- A small process of warden's own that waits for the end of the JVM and runs one sweep.

It has to keep what the present search has: a process is killed only by a token that was read just before, and only when
all 64 permission bits match. A search that kills by pid alone is no improvement.

If neither is worth it, say in [limits.md](../docs/limits.md) under "What the sandbox does not hold" that this process
runs until the next launch. Only the ownership page says it today.

## Done when

A row kills the JVM of a session with a `setsid` child and sees the child gone within a bound without another launch, or
the limits page states it.
