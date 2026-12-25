---
title: a hangup right after the end of a macOS payload loses its exit status, and no row holds what the notice says
area: terminal
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

When the terminal of an INHERIT session goes away, the session monitor writes one line: `Terminal hung up` or `Terminal
revoked`, with the state of the payload. `macos-seatbelt.md` states this. Read in the code and the rows:

- "A session sends at most one of the two notices" is held by no row. Without the line that sets `$terminal_noticed` in
  the monitor every row stays green.
- The words for the state ("after the payload ended", "while the payload was stopped", "while the payload ran") are not
  compared for the hangup. `terminal-lifetime.py` looks at the beginning and the end of the line. No row
  stages the plain "while the payload was stopped", without the hand-over to the shell, for either notice.
- A hangup that arrives after the payload ended, and before the monitor looked at it again, is reported as "while the
  payload ran", and the exit status is lost. The page names such a loss for a revocation only.
- The hangup line says that the session "ended" before the cleanup has run.

By the code a user meets the third one when he closes the window in the moment his program ends: `exitCode()` stays
empty.

## Where

`macos-session-monitor.pl` (`terminal_end_state`, `revoked`, `cleanup`, the main loop), `terminal-lifetime.py`,
`terminal-revocation.py`, `SessionSocketTerminalEnforcementTest.terminalRevocationAndShellExitReleaseThePublicLaunch`,
the terminal part of `macos-seatbelt.md`.

## Task

1. Read the root's state once more after the hangup and before the notice, and report the exit status when there is one.
2. Compare the whole line in the rows, for a running, a stopped and an ended payload.
3. Stage a hangup and a revocation together and expect one line.

## Done when

Taking out `$terminal_noticed`, swapping two of the states or leaving out the new look each turns a row red.
