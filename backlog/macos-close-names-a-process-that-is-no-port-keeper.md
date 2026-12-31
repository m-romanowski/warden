---
title: a macOS close can fail because of a process that is not the port keeper of its session
area: macos
kind: bug
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

*Reported*, macOS 26.6.2, December 2026: in three runs of a caller's suite with about 364 tests, one or two closes in a run threw
`SandboxCleanupIncompleteException` with `PORT_HOLDS`. Each named one leftover with a real parent other than 1, in a group it did not lead. The
verified keeper of the session has the parent 1, and the intermediate leads its own group. Other runs were green. Not reproduced in warden's rows.

*Read*: `MacOsPortKeeper.release` looks at every process of the user, and after the wait each one without a definite answer counts as left.
That is so when its arguments come back empty, when `sandbox_check` fails and the process still answers, when its identity is refused with
`EPERM` and no bytes, or when its token changed between two reads. The token holds the pid version, the parent and the group, so an exec, a
`setpgid` or a new parent in that moment is enough. The leftovers above had a real parent, so it was not `EPERM`, whose entry holds zeros.
Which of the others it was, and whose processes they were, is not known. The keeper of another session that has just been forked is a candidate.

One look after the wait decides. The end is confirmed by then, but the directory, the lease, the share of the proxy budget and a hinted
control-plane port stay taken until a later `close()` returns. The sweep uses the same `release`. The message calls every entry a carrier.

*Read*: `startedKeeper` reads every process of the user without catching a refused read, so an unrelated one could refuse a launch. Never seen.

[sessions-exec-during-the-look-hides-a-member](sessions-exec-during-the-look-hides-a-member.md) is the opposite fault in the reaper, a member taken
for a stranger. Finishing it does not change this one.

## Where

`MacOsPortKeeper` (`release`, `carriers`, `startedKeeper`), `MacOsSessionTeardown.releaseThePorts` with the message,
`SandboxTimeouts.portKeeperRelease`. [macos-seatbelt.md](../docs/macos-seatbelt.md), "The port keeper and the control-plane port". `MacOsPortKeeperTest` and
`MacOsSessionTeardownPortKeeperTest` hold the listing and the message on purpose.

## Task

1. Measure in a guest: close sessions while other processes of the user start, exec, end and change group or parent, and while other sessions
   start. Count which answer makes a process undecided and how long it lasts.
2. Look at the undecided again, at least once after the wait. Definite and not the keeper: dropped. The keeper: signalled, awaited, and named
   if still there. Still undecided: named. A setuid program such as `ps` answers `EPERM` as long as it lives, so the same read again is not enough.
3. In `startedKeeper` a refused read of an unrelated process may be looked at again within `portKeeperStart`. Still undecided refuses the launch.
4. Let the message tell a keeper from a process that could not be decided.

## Done when

- Unit rows for the three ends of step 2, for both ends of step 3 and for the message.
- The guest row of step 1 is green in a fixed number of closes, and the page gives the number. Or it reproduces nothing, and the page says
  what was tried.

## Rejected

- Leaving undecided processes out: that could hide a keeper that still holds the port.
- A longer `portKeeperRelease` alone: nobody looks a second time after the wait.
