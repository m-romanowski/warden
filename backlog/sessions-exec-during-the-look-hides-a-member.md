---
title: a macOS process that execs while warden looks at it can be taken for a stranger
area: sessions
kind: bug
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

To end a macOS session warden lists the user's processes and asks the kernel whether each is sandboxed and matches the 64 permission bits of
the session. A member is asked twice, and the KILL follows the second look. An exec keeps the profile, but a look during one can read as "no".

- **In the second look** the close throws `SandboxEndUnconfirmedException`, "changed its signature under a verified process identity". The
  process gets no KILL, the port stays held, and another `close()` looks again. *Measured* on macOS 26.6.2, December 2026, once in 44 runs of
  `MacOsSessionCleanupEnforcementTest.setsidMemberThatExecsItselfInaLoopIsGoneOnceCloseReturns`. That an exec was under way is inferred.
- **In the first look** the process counts as a stranger. With no other member left the close returns, and the process runs on under its
  profile with the record of its session gone. *Read* in the code, not seen.
- A process whose signature stays changed is reported by the first close only. The next one starts with a new `MacOsSessionReaper` that knows
  nothing of it and reports the end. *Read*. A payload cannot get there, because it cannot drop its profile.

## Where

`MacOsSessionReaper` (`visit`, `kill`, `sight`), `MacOsSessionMembership.observe`, `MacOsSessionOwner.reapConfirmed`, `MacOsSighting`.
`MacOsSessionReaperTest`, `MacOsSessionMembershipTest`, `MacOsSessionOwnerReapTest`, `StubMacOsProcessAccess`.
[macos-session-ownership.md](../docs/macos-session-ownership.md), "Termination and recovery", and "A process can outlive `close()`" in
[limits.md](../docs/limits.md).

## Task

1. Measure in a guest: one process asks and never kills, another execs itself in a loop. Count the wrong answers of each kind, "not sandboxed"
   and a wrong bit, how long they last, and whether the pid version is the same before and after. Try a large program and many arguments too.
2. Let the sighting name the kind of answer and the pid versions of both looks.
3. Remember in `MacOsSessionOwner` the pid and unique id of every process that matched in full. When such a process lives and does not match,
   in either look, it is undecided: no signal, scan again. It is settled when it matches and is killed, is gone, or its pid has another
   unique id. Undecided at the deadline means unconfirmed, with its pid.
4. Do not end on the first scan that finds nobody. Ask every newer process that said no once more in another scan. It is a stranger when it
   says no again with the same version, or has said no under several versions. Take the number from step 1. A program of the user that execs
   in a loop must not hold up a close.

A KILL still needs all 64 bits in the look just before it and goes to the token of that look.

## Done when

- Unit rows: a signature missing once, of either kind, ends in one KILL. Missing in the second look and the next first look does not end the
  session. One that never comes back is unconfirmed in this close and in the next. A stranger that execs before each scan ends in a fixed
  number of scans. A member never verified that says no once is killed.
- The exec-loop row is green in 500 closes in a guest, and the page gives the number.
- Or step 1 shows no wrong answer in 100,000 looks. Then the page says what was tried, and step 3 is done alone.

## Rejected

- Only scanning again after a changed signature: the next first look can misread too, and the close would return with the process alive.
- Trusting a "no" because the pid version did not change: where in an exec the version changes is not known.
- Stopping the process before the look: two members that continue each other undo it.
