---
title: an exact path written through links does not hold the links on the way
area: rules
kind: limit
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

warden locks an exact path as it is written and as it resolves to its end, and nothing in between.
[limits.md](../docs/limits.md#a-pattern-holds-a-file-only-an-exact-path-holds-a-place) states both consequences for links in a tree
that the payload may write:

- **Two links behind each other:** no rule names the second one, and the payload can turn it. The path as written then leads to the
  payload's file. The file at the resolved path stays as it was.
- **One link on macOS:** the payload can remove it, and the path ends empty. The lock there covers directories, and a link is none.
  On Linux the link stays.

Both are *measured* on both systems, each by its row. The way out that the page gives is to write what `toRealPath()` returns. A caller
who cannot, because a tool outside the sandbox uses the path with the links, has none.

## Where

`ResolvedDenySpellings.canonicalForms` and `theLeafUnderItsResolvedParent`, `AncestorLock.pin`,
`SeatbeltProfileGenerator.appendAncestorLockClauses`. The rows of `WriteDenyNewNameEnforcementTest`:
`payloadReplacesTheSecondOfTwoLinksInFrontOfAnExactPathThatNamesTheFirst` and
`linkInFrontOfAnExactPathIsNeverReplacedAndOnMacOsCanBeRemoved`.

## Task

1. Walk the path hop by hop, as `HostToolCheck.walk` does for a program, with a bound on the number of links.
2. Give every link on the way, and the directories above it, a lock of the deny. On macOS a link needs an unlink clause of its own.
3. The maintainer decides about a path that does not resolve to its end. Today only a loop or an unreadable part is refused. We
   recommend to keep that and to lock the links that are there.
4. Measure what it costs: a directory above a link on the way can no longer be moved.

A lock may only be added. The two forms of today stay, and an exception through a link stays refused.

## Done when

Both rows are turned round and show the link and the path kept on both systems, and limits.md loses the two points.
