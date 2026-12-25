---
title: some rows that assert a refusal would pass under a profile that refuses everything
area: tests
kind: test
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A row that asserts a refusal proves its rule only when the same operation succeeds beside it in the same launch. *Read* in the rows,
these have no such control:

- `AppArmorProfileGeneratorEnforcementTest`: `denyStillWinsRegardlessOfEmissionOrder`,
  `exceptionNamingTheDeniedContainerItselfStillDoesNotListIt`, `exceptionInsideTheDeniedTreeStillDoesNotListOneDirectoryThere`, and the
  other refusals for containers that [rule-model.md](../docs/rule-model.md#claims-with-no-test-behind-them) speaks of
- `OsSandboxedProcessLauncherLinuxEnforcementTest`: `callerAllowCoveringTheBridgePathCannotWriteWardensOwnMachinery` and
  `nothingInWardensOwnSessionTreeCanBeUnlinkedOrReplacedFromInside`. The link step of the second one cannot fail, because `ln -s`
  without `-f` refuses an existing name by itself
- `SeatbeltProfileGeneratorEnforcementTest.denyingReadBesideExecuteRefusesEveryNameThePayloadCouldRunUnder` on macOS: nothing in the
  rules grants `EXECUTE`, so the program would run nowhere even without the deny. The row tries `mv` and `cp`, and macOS lets a payload
  make hard links, which it does not try. The Linux row grants `EXECUTE` and shows the move alone

## Task

1. Add the operation on a granted neighbour to each row of the list, in the same launch, and assert that it succeeds.
2. macOS: grant `EXECUTE` over the tree, and try `mv`, `cp` and `ln`.
3. Bridge tree: use `ln -sfn`, or a call that replaces, and an own directory under `/tmp` as the control.
4. Take the lines out of the pages' lists of claims.

## Done when

Each row is red when its rule is taken out and green with it, and no row of the list is left in the pages.
