---
title: the cleanup of some rows ends processes by a pid it did not check
area: tests
kind: test
target: later
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Some kernel rows for macOS end what is left after a red row by a pid from a file. The payload under test writes that file,
and the pid may belong to another process by then. They run as the user, so a wrong pid ends a program of the user.
*Read* in the code, it has not happened.

- `SessionSocketCrossJvmEnforcementTest.removeOnlyThisTestsFiles` ends every pid of its list. It checks neither that the
  number is above 1 nor what runs under it
- `SessionSocketProcessTeardownEnforcementTest.stopEverythingThisTestStarted` checks that the command line starts with
  `/bin/bash -c`, `/bin/sh -c` or `/bin/sleep`, or looks like its Python. Any shell of the user matches that. It does not
  end the session monitor, a Perl program, so a red row leaves that one running

## Where

The two classes. How others do it: `TestPortKeepers.endIfStillListed` looks for the exact command of a keeper first, and
`TestProcesses.killProcessGroup` ends a process the test started itself.

## Task

1. Keep the `Process` or `ProcessHandle` of what the row started and end that one. It covers the monitor.
2. For a pid that the payload reports, read its start time at that moment, while the row knows that the process lives, and end it
   later only where the pid still has the same one. A start after the row's own names no process, another test may have
   started it.
3. Search the test tree for further places: `ProcessHandle.of(` followed by `destroyForcibly`.

## Done when

No test ends a process by a pid whose start time it did not take while the process was known to be the row's own, and a
row that is made to fail leaves no monitor.
