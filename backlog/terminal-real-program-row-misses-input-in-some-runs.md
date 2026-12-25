---
title: in some runs a real terminal program under warden on Linux does not show an interrupt or a new window size
area: terminal
kind: question
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

`LinuxRealTuiEnforcementTest.openCodeReadsInterruptsResizesAndExitsWithoutShell` starts a real terminal program under
warden with an EMBEDDED terminal, types, sends Ctrl-C, changes the window size and lets it exit. On Ubuntu 26.04,
December 2026, the class was red in 2 of 10 runs and in 1 of 5. The report then ends after `raw-screen`: the driver ran
into "Timeout waiting for OpenCode composer" or got no `interrupt-input`, and the program ended with 1 in place of 0. In
one run the row with a stop had no `resumed-input` either. Later whole gates were green, on code that changed nothing
about it, so nobody knows whether it still happens.

Two explanations are open. The driver writes before the program reads the terminal, then the row is wrong. Or bytes get
lost between the terminal and the program, then users of EMBEDDED sessions meet it.

## Where

`LinuxRealTuiEnforcementTest`, `linux-real-tui-runner.py` (`draft`, `await_condition`, the wait after "Ask anything"),
`EmbeddedTerminalStarter`, `payload-loader.c` (`take_the_terminal`), `LinuxEmbeddedTerminal`. The row runs the same
program without warden as its control.

## Task

1. Loop the class 50 times in the Linux guest, quiet and busy, with the program version of the provisioning script, and
   count red runs of the control and of the sandboxed part apart.
2. Record for each run when the program set raw mode, when the driver wrote and when the first byte came back.
3. If the control goes red too, wait in the driver for what the program shows before the first write.
4. If only the sandboxed part goes red, reduce it to a small program that reads the terminal, and find which step loses
   the byte. That is a bug of its own and gets fixed here.

## Done when

`docs/measurements/linux-real-tui-verification.md` names the cause, and the class is green 50 times on a busy guest. Or
nothing was red in 50 quiet and 50 busy runs, and that page says what was run and recorded.
