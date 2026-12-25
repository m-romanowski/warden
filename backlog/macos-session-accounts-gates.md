---
title: release 6.0 has not been run as a whole
area: macos
kind: test
target: 6.0
breaking: no
size: L
needs: [macos-session-accounts-terminal-programs, macos-session-accounts-docs-and-move, macos-session-accounts-attested-binaries, macos-session-helper-open-points]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

The parts of the pool were measured one by one on a virtual Mac with nothing else running. Nobody has seen several
sessions end together, sessions under load, or an Intel Mac. The whole gate of the helper, with every fault in its
four build variants, was never run on the last state of the branch.

## Where

`scripts/verify-both-kernels.sh`, [real-kernel-validation.md](../docs/real-kernel-validation.md), `check.yml`, and on
the branch the task `sessionHelperGate`.

## Task

1. `check` on both systems, the kernel rows in both guests, and `sessionHelperGate`. It has about 2500 faults and
   takes hours one after another. A Gradle property sets how many run beside each other. Decide by a measurement
   whether it needs a job of its own in `check.yml`.
2. Extend the provisioning of the virtual Mac: a pool for its user, and a Mac that never had one for the first
   install.
3. Sessions at once: as many as the Mac has slots, all closed in the same moment, 20 times, once with every processor
   busy. The virtual Mac allows 2000 processes by default, so raise that or lower the budget.
4. A cut of the power behind an install, an uninstall and a close, on a real disk. Without one the hard stop of the virtual Mac
   takes its place, when the maintainer accepts it.
5. Two programs with different releases on one Mac: the newer installs, the older starts a session, the older
   uninstalls.
6. The move from 5.0 with a session of 5.0 left behind.

## Done when

- All of it is green on the commit that is released, with the four programs of the attested build. Where 4 had no real disk,
  `docs/macos-session-pool.md` keeps that under "Claims with no test behind them".
- The numbers of 3 stand in `docs/macos-session-pool.md`.
- Every other task with `target: 6.0` but the overview is gone from this directory. Both go with this one.
