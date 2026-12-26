---
title: macOS egress controls depend on the state of the machine
area: tests
kind: test
target: 5.1
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

The rows are in `SeatbeltServiceEgressEnforcementTest`. Each red was seen on macOS 26.6.2 in December 2026 or before, and in each the
payload reached nothing.

- `openingUrlFromTheSandboxReachesNothingThatOpeningItOutsideReaches` opens three URLs outside the sandbox as its control. In three whole gates
  Safari did not fetch them within the 210 s the row waits. Alone the row passed each time.
- `backgroundUrlSessionDownloadReachesNothingUnderTheDecidedGrantsThatItReachesUnderEveryService` and
  `inProcessUrlSessionFromTheSandboxReachesNothingThatTheSameSessionOutsideReaches` want no new name in the temporary directory of the
  user at the end. In a guest just booted, with this class run alone, `warden-sessions` and `com.apple.dataaccess` appeared there: the
  session root that warden makes at its first launch, and a directory of a system service.

The three fetch rows in `SeatbeltTrustServiceEgressEnforcementTest` have no outside metadata fetch on GitHub macOS
26.7.3 arm64. The listener receives nothing even when trust evaluation completes. On the macOS 26.6.2 guest those
controls fetch metadata. The rows now report an assumption when that measured control is absent, and keep every
sandbox assertion when it works. The pinning diagnostic alone cannot explain the difference because both machines print it.

A red that says nothing about warden costs an hour of a gate, and the next real one is read as noise.

## Where

`SeatbeltServiceEgressEnforcementTest.assertRouteReachesOnlyFromOutside`, `ServiceRoutes.appearedSince`,
`ServiceRouteListener.COLD_APP_WINDOW`, `SeatbeltTrustServiceEgressEnforcementTest`, `TlsProbeServer.issue`.

## Task

1. Let the last two rows look for what the probe itself leaves behind, by its own name, in place of any new name.
2. Start Safari before the control of the first row and wait until it has fetched one URL. Without that fetch the row says that its control did
   not run, in words that nobody takes for a way out.
3. Find which machine state makes the trust-service outside controls fetch metadata. Measure both releases with fresh
   certificates and listeners. Keep the known limit red if its sandbox fetch or sender checks fail after a working control.

## Done when

The class is green alone in a guest just booted, three times, and in a whole gate. Each of the two corrected rows was seen red once with a file of
the probe left behind. The trust-service rows execute all their fetch claims on both releases, or their assumptions name
the measured machine prerequisite and docs/real-kernel-validation.md says how to supply it.
