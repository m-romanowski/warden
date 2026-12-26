---
title: a macOS process never seen before can be taken for a stranger while it execs or ends
area: sessions
kind: bug
target: 5.1
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

*Measured* on macOS 26.6.2: a member that was sent its KILL answered all 64 bits, and 25 microseconds later the same process with the same pid
version answered the second bit wrong. In the next scan it was gone. So a process that goes away can answer as a stranger, without an exec. A
member that execs in a loop answered bit 12 wrong once and was gone at the read after it.

*Read*: `MacOsSessionOwner` remembers verified pids and unique ids for its lifetime.
A remembered member's negative look is undecided. A sweep that gives up drops its owner and memory, so the next sweep starts without it.
See [Termination and recovery](../docs/macos-session-ownership.md#termination-and-recovery).

*Read*: a process never verified counts as a stranger on its first negative look. With no other member left the close can return while
that process runs on under its profile with its session record gone. This case has not been measured.

## Where

`MacOsSessionReaper` (`visit`, `remember`, `undecided`), `MacOsSessionMembership.observe`, `MacOsSessionOwner.reapConfirmed`, `MacOsSighting`.
`MacOsSessionReaperTest`, `MacOsSessionMembershipTest`, `MacOsSessionOwnerReapTest`, `StubMacOsProcessAccess`.
[macos-session-ownership.md](../docs/macos-session-ownership.md), "Termination and recovery", and "A process can outlive `close()`" in
[limits.md](../docs/limits.md).

## Task

1. Measure in a guest: one process asks and never kills, another execs itself in a loop, a third ends while it is asked about.
   Count the wrong answers of each kind, "not sandboxed", a wrong bit and a process that reads as gone, how long they last, and whether
   the pid version is the same before and after. Try a large program and many arguments too.
2. A scan lists again until no process is new, but looks at each only once. Ask every newer process that said no once more. It is a stranger when it
   says no again with the same version, or has said no under several versions. Take the number from step 1. A program of the user that execs
   in a loop must not hold up a close.

A descendant's KILL still needs all 64 bits in the look just before it and goes to the token of that look.

## Done when

- Unit rows: a stranger that execs before each scan ends in a fixed number of scans. A member never verified that says no once
  is killed.
- The exec-loop row is green in 500 closes in a guest, and the page gives the number.
- Or step 1 shows no wrong answer in 100,000 looks. Then the page says what was tried, and no retry rule for never verified processes is
  needed.

## Rejected

- Only scanning again after a changed signature: the next first look can misread too, and the close would return with the process alive.
- Trusting a "no" because the pid version did not change: where in an exec the version changes is not known.
- Stopping the process before the look: two members that continue each other undo it.
