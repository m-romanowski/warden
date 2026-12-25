---
title: the system files that the profiles grant for TLS and name lookups are held as profile text and hardly by a kernel row
area: tests
kind: test
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

warden grants a payload the trust store and the tables for hosts, services and protocols without a rule. The profiles stored for
`ruleSetWithoutAnyExceptionKeepsItsStoredTextOnBothPlatforms` hold the text of these grants. That the text opens what a client needs
is held in part. Where it does not, every https client fails with a message about certificates that names no file.

- **Linux, the trust store.** The profile includes `abstractions/ssl_certs` of the distribution. No row reads the bundle inside.
  The https rows of `OsSandboxedProcessLauncherProxyRouteTest` end at the answer to CONNECT.
- **macOS, hosts, services, protocols and time zones.** Only the trust store is held there, by
  `theEtcSymlinkEntryIsWhatOpensTheTrustStoreEveryTlsClientCompilesIn`.
- **Linux, what the two abstractions open beyond that** depends on the distribution, and nobody would see a change of it.

*Read* in the rows and the lists of claims.

## Where

`PolicyHalves.TRUST_STORE_ABSTRACTION`, the bootstrap reads of `SeatbeltProfileGenerator`, `TlsProbeServer`.
[linux-apparmor.md](../docs/linux-apparmor.md#claims-with-no-test-behind-them) and
[macos-seatbelt.md](../docs/macos-seatbelt.md#claims-with-no-test-behind-them).

## Task

1. Linux: read `/etc/ssl/certs/ca-certificates.crt` in a launch. Then a handshake of `curl` with `TlsProbeServer` under
   `LoadedAppArmorProfile`, because the proxy of a launch refuses a server on loopback and has no seam for that on Linux. The server's
   issuer is not in the system's bundle, so assert that the client refuses it for its issuer and not for a missing bundle, and that
   the same call with the test's own `ca.pem` succeeds. Red with the include taken out, `loadEdited` can do that.
2. macOS: resolve a service name and a protocol name inside and read a time zone, red with each entry taken out.
3. Linux: write down which paths the two abstractions grant on Ubuntu 26.04 and compare them in a row, so that an update of the
   distribution shows. If that turns out to change with every update, leave it out and say so in the page.

No address outside the machine is needed for any of this.

## Done when

Both pages quote a row in place of the claims, or say for the abstractions why none can hold them.
