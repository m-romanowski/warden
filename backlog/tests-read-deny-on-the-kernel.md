---
title: what a read deny promises beyond the read itself is held by profile text and not by a kernel row
area: tests
kind: test
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A read deny over credentials is the rule most callers write. That it refuses the bytes is held on both kernels by the deny matrices.
These parts of the promise are not:

| what | what holds it today |
| --- | --- |
| macOS, the file under another case or Unicode form of the denied name | the rows for the forms deny `WRITE`. For `READ` only the metadata of a directory is held |
| deleting a read-denied regular file, macOS, and Linux under an exact path | clause text |
| `mkdir` at a name that a pattern deny covers, both | nothing |
| Linux, `WRITE` beside `READ` as the remedy for a free covered name | nothing |
| Linux, writing and appending at an exact read-denied name | nothing |
| macOS, a hard link onto a name that a pattern read deny covers | nothing |
| a deny that ends in a separator and leads through a link | nothing, and the derived spelling loses the separator, so it may cover a file there |

*Read* in the rows and in the pages. By the clauses all but the last do what the pages say.

## Where

[limits.md](../docs/limits.md#a-read-deny-written-as-a-pattern-leaves-its-names-fillable) with its table and the quotation below it,
[deny-spellings.md](../docs/deny-spellings.md#claims-with-no-test-behind-them). `SeatbeltFoldedSpellingEnforcementTest` with
`FoldedDeny` and `FoldedSpelling`, `AppArmorDenyEnforcementMatrixTest`, `SeatbeltDenyEnforcementMatrixTest`,
`ResolvedDenySpellings.canonicalForms`.

## Task

1. **The other spelling first.** Give `FoldedDeny` the access kinds as a parameter and read the file under every `FoldedSpelling`. An
   ordinary file beside it, read under its other spelling in the same launch, is the control. It shows that the volume folds the name.
2. The operations of the table with `DirectCalls`, each beside the same operation on a granted neighbour, both systems in one class.
   It has no append yet.
3. The separator: look which names the derived clauses cover. If a file is covered, the maintainer decides whether the separator has
   to travel. We recommend it.
4. Correct the pages: a quotation in place of "held by profile text only" and "no test".

## Done when

Each line of the table names a row, and the two pages say so. A row on a refusal was seen red without its clause, one on an allowed
operation, `mkdir` under a pattern, was seen red with a deny that refuses it.
