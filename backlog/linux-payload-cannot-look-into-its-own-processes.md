---
title: on Linux a payload can neither trace its own child nor read the environment of a process of its own session
area: linux
kind: gap
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

`strace`, `gdb` and every other tool that attaches to a process are refused in the sandbox, also on a child the payload started
itself. So is reading `/proc/<pid>/environ` of another process of the session. Both end with `EACCES`. The payload's profile holds no
`ptrace` rule for the label its processes carry, so only the default of the distribution's base abstraction is left, and that names one
profile alone. Measured on Ubuntu 26.04 and held by
`PayloadPeerEnforcementTest.everyPeerAnswersaPayloadAsItDidWhenItsLabelHeldThreeNames`, in its answers `ptrace-child` and
`read-environ-of-parent`. The same calls work under a bare `bwrap`.

A debugger, a profiler or a test that reads the variables of its child meets this. The error names nothing that would lead to
warden. [limits.md](../docs/limits.md#what-the-sandbox-does-not-hold) states it. macOS lets a payload read the arguments and
variables of its own session.

## Where

- `AppArmorProfileGenerator`, next to the `signal` rule for the stacked label, and the section "The reason comment and signals" of
  [linux-apparmor.md](../docs/linux-apparmor.md#the-reason-comment-and-signals)
- `scripts/install-apparmor-policy.sh`, which writes the other three profiles of a session. Each of them allows `ptrace` already

## Task

1. Measure `ptrace (read, readby)` for the stacked label of the same session, written as the `signal` rule writes it, on its own.
   Reading `environ` and running `ps e` need no more.
2. Decide `trace` apart from it. A payload that traces its own child gets no right the child lacks, but check the processes of
   the session that are warden's own: its bwrap, its bridge and `socat`. A payload must not trace or read any of them.
3. Grant what holds. **The maintainer decides**, we recommend reading without a switch, and `trace` only when 2 holds.

## Done when

- Rows in the Linux guest: a payload reads the environment of its own child, and it is refused for the session's init, the bridge, a
  process of another session and a process of the host.
- `docs/limits.md` states what stays refused. When nothing is granted, it says why, and the rows of today stay.
