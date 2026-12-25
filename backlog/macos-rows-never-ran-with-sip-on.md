---
title: no kernel row on macOS is known to have run with System Integrity Protection on, as the Macs of users have it
area: macos
kind: test
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

The macOS guest that decides warden's claims runs with System Integrity Protection off. The Macs of users have it on. It changes
what the kernel answers: it hides the variables of protected programs and drops `DYLD_` variables for them, for example. So
each claim of `docs/macos-seatbelt.md` about what a payload reads of other processes, about the services and about the start of
`sandbox-exec` is measured in a state that a user does not have. Most should hold there as well, and nobody has looked. The page says this for the
process information and the network state alone, under "Claims with no test behind them".

Whether the hosted macOS runner of the CI has it on is not recorded anywhere. `csrutil status` there would answer it.

## Where

- the kernel rows named `Seatbelt*EnforcementTest` and `MacOs*EnforcementTest`, started by the enforcement gate
- `.github/workflows/check.yml`, `scripts/provision-macos-vm.sh`, `scripts/verify-on-macos-vm.sh`
- `TestProcessesDyldTest`, the only class that reads `csrutil status`
- [real-kernel-validation.md](../docs/real-kernel-validation.md)

## Task

1. Print `csrutil status` in the CI job and in the gate's own output, so that every report says under which state it was made.
2. If the runner has it on, compare the two reports row by row. That alone may close most of this task.
3. If not, provision a second macOS guest with it on and run the gate there once for a release. Rows whose target is a protected
   system program need another target, because the kernel then refuses what the sandbox was asked to refuse, and the control
   outside fails.
4. Correct the pages where an answer differs.

## Done when

- One whole macOS gate with System Integrity Protection on is green, and `docs/real-kernel-validation.md` says how to repeat it.
- The sentence about it in `docs/macos-seatbelt.md` is gone or names what is left.
