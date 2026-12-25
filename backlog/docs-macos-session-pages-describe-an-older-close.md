---
title: the pages on macOS sessions describe a lock, a sweep and a guard that the code no longer has
area: docs
kind: bug
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Parts of two pages tell an earlier design. A reader who changes the close by them would undo what holds today. *Read*,
page against code.

[macos-session-ownership.md](../docs/macos-session-ownership.md):

| the page says | the code does |
| --- | --- |
| the record is held by a POSIX lock, and a second open in the same JVM is refused before the file is opened | `MacOsSessionLease` takes `flock`. A second open in the same JVM opens the file and reads that it is busy |
| a cleanup that fails releases the ownership lock | that holds for the sweep of an abandoned session. An unconfirmed close keeps the directory, the lock, the proxy and the ports, `MacOsSessionTeardownEnforcementTest.endUnconfirmedOnceKeepsTheDirectoryTheLeaseAndThePortAndTheSecondCloseFreesThem` |
| close "releases the proxy, then performs native cleanup" | the proxy stops serving, the end is confirmed, then the port keeper, the holds and the directory go |
| a survivor of an unconfirmed sweep can reach a later proxy on its old port | the new proxy leaves that port out, `MacOsSessionRootLaunchTest.anUnconfirmedAbandonedSessionsProxyPortIsSkippedAndBothItsPortsRefuseaHintedLaunch` |

The page does not mention `m-root-lock`, `m-owner-staged`, the ports and the port keeper in the record,
`SandboxTimeouts.abandonedSessionReclaim`, or that a launch which had to wait for the root lock clears nothing.

[macos-seatbelt.md](../docs/macos-seatbelt.md), section "Teardown": the bind guard is said to close before the stop and to
come back as a new one that cannot reach a reparented child. The guard now keeps asking through the stop and an
unconfirmed end, and ends such a child,
`g1ReturningCloseWithTheEndUnconfirmedLeavesaGuardThatEndsaSetsidChildListeningOnTheWildcardOfTheControlPlanePort`.

[network-egress.md](../docs/network-egress.md), section on the budget, counts pipes of a guard that runs `lsof`. It runs
`netstat`.

The Javadoc of `SandboxedProcess.close` lists what macOS keeps after an unconfirmed end and leaves out the share of the
proxy budget and the port keeper.

## Task

1. Rewrite "Termination and recovery" of the ownership page from `MacOsSessionTeardown`, `MacOsSessionStore`,
   `MacOsSessionRootLock` and `MacOsSessionMetadata`. Keep the part on membership, it agrees with the code. "Evidence and cost"
   says once more that such a close still releases the lease.
2. Put the guard's paragraph right, and say what an end that stays unconfirmed costs: one `netstat` every
   `SandboxTimeouts` guard interval for as long as the JVM lives, and nobody asks again before the next `close()`.
3. Name a row for each claim. Check that `ProxyFixedShare` still counts the right pipes.

## Done when

Every sentence of the two sections has a class or a row behind it, and the words "POSIX lock" and "`lsof` start" are gone.
