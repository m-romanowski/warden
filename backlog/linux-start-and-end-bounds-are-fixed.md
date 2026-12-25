---
title: on Linux three waits of a session are fixed, so a caller whose machine does not fit them has no way out
area: linux
kind: limit
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

`SandboxTimeouts` holds the waits a caller may set. These are constants of warden-core instead (read):

| wait | value | constant | what it costs when it does not fit |
| --- | --- | --- | --- |
| start of a session's process | 30 s | `SessionProcessStarter.START_BOUND` | the launch is refused, and each launch queued behind a blocked one too |
| end of a sandbox after the kill | 2 s | `SessionEnd.END_BOUND`, `SessionProcesses.BOUND` | on a starved machine `close()` throws though the end comes a moment later |
| reclaiming old sessions at the first launch | 5 s | `BwrapSessionStore.SWEEP_BOUND` | the first launch of a JVM waits up to that long |

`docs/major-version-notes.md` says of the first that no setting changes it. A log file that is a FIFO without a reader blocks a start, and so
can a slow network file system. No user has reported one of the three. The idle timeouts of the proxy are a task of their own,
`egress-idle-timeouts-of-the-proxy-are-fixed`.

## Where

`SandboxTimeouts` in warden-api and the constants above. The numbers are held today by
`SessionProcessStarterTest.statedNumbersAreWhatTheStarterRunsOn`, `SessionProcessesTest.statedNumbersAreWhatTheScanRunsOn` and
`BwrapSessionSweepsTest.statedNumbersAreWhatTheSweepRunsOn`.

## Task

1. Take the start bound first, it is the one a caller can meet on a healthy machine. Give it a default of 30 s, a smallest and a largest value,
   and Javadoc that says that starts run one at a time and what a long bound does to the launches behind.
2. Do the other two only for a machine that needs them. No value of any of them may switch a protection off: a session that cannot be
   proved empty stays kept whatever the bound is.
3. This task owns the change of the record `SandboxTimeouts`. The present constructor stays beside the new one, as in
   `SandboxLimits`. A record pattern of a caller has to be changed, name that in the release notes.
   `egress-idle-timeouts-of-the-proxy-are-fixed` comes after it in the same release, so that callers see one change.

## Done when

- A blocked start is refused at the value the request sets, held by a row, and the notes no longer call it fixed.
