---
title: a macOS payload cannot resolve a path below a directory that the profile itself opens
area: macos
kind: question
target: 5.1
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

For each allow of a caller the profile gives metadata on every directory above it, so that `realpath`, node's `realpathSync`
and Java's `getCanonicalFile` work. *Read* in the code: the grants of the profile itself (`/usr/bin`, `/usr/lib`, `/usr/share`,
`/System/Library`, `/private/etc/ssl` and others) do not go through that step.
Without a rule of the caller below them, `/usr` and `/System` refuse their metadata, *measured* on macOS 26.6 and held by
`SeatbeltRootListingEnforcementTest.refusesStatOfEveryRootEntryButTheNamesTheProfileAddresses`. By the code `/private` and
`/private/etc` do the same. A program that resolves a path there should fail or take a detour. That was not measured. A launch without any allow of the
caller has no metadata of `/` either, and there `realpath` failed on every first path, *measured* on macOS 26.6.

What a detour can cost was *measured* with JDK 25 on `/dev`, which the profile names for this reason: without the metadata of
`/dev` the JDK could not resolve `/dev/random`, fell back to a generator of its own without a word, and the first random
number took 8 s.

## Where

`SeatbeltProfileGenerator.BOOTSTRAP_ALLOWANCES` and `appendDirectoriesOnTheWayClauses`, "The directories above a grant" and
"The bootstrap" in [macos-seatbelt.md](../docs/macos-seatbelt.md), `SeatbeltAncestorMetadataEnforcementTest`.

## Task

1. Measure in the macOS guest, with no rule of the caller but the workspace: `realpath`, node's `realpathSync` and Java's
   `getCanonicalFile` on a path below each directory that the profile opens. Write down which directory is refused.
2. Look for programs that take a detour without a word, as the JDK did, and not only for those that fail.
3. Give metadata on the refused directories, by name, or let the profile's own grants go through the same step. Say what
   else a payload learns by it.

## Done when

A row resolves a path below each directory that the profile opens, or the page says which ones cannot be resolved and why
that is wanted.
