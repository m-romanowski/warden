---
title: a macOS session costs about 7 % of a processor core as long as it runs, also when its payload does nothing
area: macos
kind: limit
target: 5.1
breaking: no
size: M
needs: [sessions-exec-during-the-look-hides-a-member]
checked: v5.0.0
---

## Fact

*Measured* on macOS 26.6.2, Apple M1, Java 25.0.2, about 815 processes on the host, one session with an idle server as its payload, from two
`jcmd <pid> Thread.print` and `ps`: in 100 s the thread `warden-macos-payload-descendants` took 7.2 s of processor time, the payload 0.09 s and
the whole JVM 7.8 s. In another JVM with two sessions the threads had taken 670 s in 2.5 hours and 265 s in 76 minutes, 7.4 % and 5.8 % of a
core. The host was busy with other programs.

*Read*: `MacOsPayloadDescendants.watch` starts a pass 10 ms after the last one ended, until the payload and all it has seen are gone. A pass
calls `ProcessHandle.descendants()` for the payload and for each child that has lost its parent. The JDK lists all processes of the host for
each call, and at least twice when there are more than 100. So the cost should grow with the sessions, with every live child, more with one
that lost its parent, and with every process on the host. Only the first is measured.

A caller that keeps sessions open for hours pays in battery and heat. The interval is a constant, and no page gives the cost.

*Read*: the watch keeps a child that later leaves its parent, so that `destroy()` and a close can send it TERM, and a close can wait for it and
KILL it by its handle. A close also scans for the signature of the session, but that scan only sends KILL, and `destroy()` does not scan. See
[macos-seatbelt.md](../docs/macos-seatbelt.md) and [Termination and recovery](../docs/macos-session-ownership.md#termination-and-recovery).

## Where

`MacOsPayloadDescendants` and its owner `MacOsSessionProcess`. Its readers `SessionProcessTermination`, `MembershipPayloadEnd` and
`OsSandboxedProcess`. The scan: `MacOsSessionReaper`, `MacOsSessionMembership`, `MacOsSessionOwner`, `MacOsSessionTeardown`.

## Task

1. Measure in a guest: an idle session with 500 and with 1,000 processes, one and four sessions, a payload with no and with 50 live children.
2. Find out what `destroy()` and a close lose without the watch: which children only the scan finds then, and which get no TERM or no grace.
3. We recommend no steady watch if the scan can hand its members to `destroy()` and to the graceful part of a close. The scan alone would then
   end a detached child, so its first wrong answer has to be solved before, see `needs`. If the watch stays, list once for all sessions of the
   JVM and let the wait grow to a fixed maximum while nothing changes. The maintainer decides if a detached child would lose its TERM or grace.

What has to stay: a close ends every member it ends today, helpers are never signalled, and a reused pid is never taken for a child.

## Done when

- A guest row holds a bound on the processor time of an idle session with 1,000 processes, taken from step 1, and the page gives the number.
- A new guest row: a child that called `setsid` before its parent ended finishes its TERM handler at a close. Or the page says what it gets.
- Or the watch stays as it is. Then the page gives the measured cost and the reason.

## Rejected

- Only a longer fixed interval: a child that detaches is missed more often from the first second on, and the cost still grows with the host.
