---
title: the base of every macOS profile brings allows of its own, and not each of them was decided
area: macos
kind: question
target: later
breaking: no
size: L
needs: []
checked: v5.0.0
---

## Fact

Each profile starts with `(version 1)`, and this language version brings allow clauses that `(deny default)` does not take back. What warden does
not name stays granted. warden denies the process information, the socket lists, coalitions and System V IPC by name. The page lists
what it left open on purpose or for want of a way, under "Left open" in
[macos-seatbelt.md](../docs/macos-seatbelt.md#what-a-payload-learns-about-other-processes): the signing identity and the container path of any process,
whether a process is sandboxed, properties of hardware and drivers, NVRAM variables, the ids of coalitions, and whether a path exists.

All of these are information about the machine and its programs. The list came from measurements one by one. No row compares it with
the full set of allows that the base brings, so a macOS release that adds one goes unseen.

## Where

- `SeatbeltProfileGenerator`, the bootstrap text, and
  `SeatbeltProfileGeneratorTest.narrowsSysctlAndProcessInformationByTheseClausesInThisOrderWhateverTheCallerWrites`
- `SeatbeltProcessInfoEnforcementTest` and its neighbours for how a question is asked inside and outside

## Task

1. Take the names of all operations from the system and not from a list of ours.
   `/usr/bin/dyld_info -section __TEXT __cstring /usr/lib/libsandbox.1.dylib` prints them in one block that begins with `default`
   (seen on macOS 26.6.2). Other words follow it, so find out first how `sandbox_check` answers a name that is no operation. Ask
   it for each, without a path, about a process under `(version 1)(deny default)`. Keep the allowed ones as a kernel row, each with a
   decision: denied, needed with the reason, or open. The row turns red for a name it does not know. An operation that the base
   allows for some targets alone may answer as refused, so say on the page that the row does not see it.
2. For each open one, measure whether a deny by name holds and what a payload loses: curl, git, node, Python, Go and a JVM,
   as the rows of `SeatbeltServicePayloadTlsTest` run them. Start with `process-info-codesignature` and
   `process-info-sandbox-container`, which have names of their own and no known user. **The maintainer decides** on a deny that costs
   one of them something, we recommend to leave it open then.
3. Look at a newer language version that brings no allows only after that. It changes every profile, so it is a task of its own.
4. Report a newly found opening that `docs/` does not state as the README of this directory says, not here.

## Done when

- The row exists, and each operation it lists is denied or has its reason on the page.
