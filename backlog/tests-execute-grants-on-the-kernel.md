---
title: what an EXECUTE grant opens for a binary, a script and a moved program is held by no kernel row
area: tests
kind: test
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Every payload outside `/bin` and `/usr/bin` needs an `EXECUTE` grant, on macOS since 5.0. The pages say three things about it that
follow from the profile text and that no row tries:

- `EXECUTE` alone runs a native binary, and a script needs `READ` beside it, because its interpreter opens the file.
- Under a write deny whose directories may move, beside an `EXECUTE` allow over the same pattern, the payload can prepare a program in
  a directory of another name, move it to the covered place and run it there. The page warns the caller of it.
- A deny that names only `LOCK` refuses renaming the directory above its target. For `EXECUTE` this is held on Linux by
  `executeDenyHoldsWhereTheWriteGrantNamesDirectoriesOnly`. On macOS a deny of `LOCK` alone is refused, so this part is Linux only.

`executeRunsTheBinaryTheBootstrapLocationsDoNotCover` and its macOS counterparts grant `READ` with `EXECUTE`, so they do not tell the
two apart.

## Where

[rule-model.md](../docs/rule-model.md#claims-with-no-test-behind-them) and "A write deny whose directories may move" there,
[limits.md](../docs/limits.md#claims-with-no-test-behind-them). `AppArmorProfileGeneratorEnforcementTest`,
`SeatbeltProfileGeneratorEnforcementTest`, `WriteDenyNewNameEnforcementTest`. Both platform classes compile a native program for their
rows already.

## Task

1. One launch for each system with `EXECUTE` alone over a compiled program and over a script: the first runs, the second does not. With
   `READ` beside it both run. Read the binary with `cat` as well, that has to be refused.
2. A program prepared under another name, run at the covered place, with the rule in both forms of `PatternDirectories`: it runs with
   `MOVABLE` and does not with `HELD`.
3. Linux: the rename of the directory above a `LOCK` deny, beside the rename of a neighbour.

If step 1 turns out otherwise on one kernel, the page is wrong and the README's advice on `EXECUTE` has to be looked at again.

## Done when

The three claims have their quotation in the pages and are gone from the lists, or the page and the README say what the kernel did.
