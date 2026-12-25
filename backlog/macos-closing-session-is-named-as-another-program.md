---
title: a control-plane port that a closing warden session still holds is reported as held by another program
area: macos
kind: gap
target: later
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

A launch on macOS asks for a `controlPlaneHint` while an earlier session on the same port is closing. The bind fails, and
only then warden looks for the record of the session that holds the port. The record can be gone in between. The launch is
refused with the right type and the right port, and `holder()` says "another uid or another program". *Measured* on macOS
26.6.2, once in a whole run of the kernel rows, December 2026. The next launch, after the close had returned, started.

The refusal is right, and `holder()` is documented as best effort. A caller who logs it looks for a foreign program that
does not exist, in place of trying again.

## Where

- `ControlPlanePortHolder.named`, called from `ControlPlaneMarker.hold`
- `SandboxControlPlanePortHeldException.holder`
- `MacOsLaunchKeeperEnforcementTest.k2ReducedRelaunchOnTheControlPlanePortOfaSigkilledHolderLaunchesAndaConcurrentOwnCloseNeverLeavesTwoLiveSessionsOnIt`
  takes both names for this reason

## Task

Let the words say what warden knows: nobody it can name holds the port, or whoever held it has just let go. Keep the type,
the port and the immediate refusal without a wait. Do not bind a second time to find out, that would be a retry by another
name. Say in the documentation of the exception that a caller who has just closed a session can try again.

## Done when

`ControlPlanePortHolderTest` holds the new words for a port that no record and no port keeper names.
