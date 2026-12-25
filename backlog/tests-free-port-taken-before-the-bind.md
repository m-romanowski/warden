---
title: test rows can fail because their free port was taken before they bind it
area: tests
kind: test
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Many rows ask for a free port, close it, and let another process bind it a moment later. In between any program can
take it. The probe asks on the loopback address only, and the listener then often binds `0.0.0.0`, so a port that is
taken on another address, the wildcard for example, can count as free.

`SandboxControlPlaneBindGuardTest.consumerThatBlocksOnTheViolationReportDoesNotDelayTheDestroy` failed once with
"Address already in use" on a busy Mac. Which of the two it was is not known. The rest is read in the code.

## Where

- `freePort()` in `SandboxControlPlaneBindGuardTest`, which uses it in about 60 places, with `listening` and
  `listeningOnEach`
- copies of the method in `SandboxControlPlaneBindGuardRealQueryTest`, `SandboxedPayloadRows`, `MacOsLaunchSequenceTest`,
  `MacOsLaunchKeeperEnforcementTest`, `MacOsSessionRootLaunchTest` and `OsSandboxedProcessStopFailureTest`
- `ForeignSockets.freePort` already tries both wildcard addresses

## Task

1. Where the row starts the listener itself, let it bind port 0 and print the port it got, and give that port to what is
   tested. Then nothing is left to be taken. `listeningOnEach` needs one number on two addresses, so its second bind can still
   be refused, and both are repeated then.
2. Where the port has to be known before the listener starts, as for a `controlPlaneHint`, use `ForeignSockets.freePort`.
   It closes the second reading and leaves the first, so repeat the step with another port when the bind is refused for a
   taken port, and only then.
3. Remove the copies.

## Done when

One method hands out free ports, no row of `SandboxControlPlaneBindGuardTest` lets go of a port that it binds again but
those of step 2, which repeat, and
the class is green 20 times while another process opens and closes ports all the time.
