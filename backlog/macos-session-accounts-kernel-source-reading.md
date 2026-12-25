---
title: the proof that a macOS session has ended rests on three unread facts of the kernel
area: macos
kind: question
target: 6.0
breaking: no
size: M
needs: [macos-session-accounts-branch-onto-release]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

The helper reports the end of a session after it has filled the account's process limit and two listings in a row were
quiet. That is a proof only when the kernel behaves in three ways that no test can see, because each is about one
instant. The behaviour around them was measured on macOS 26.6.2, the source was not read. Nothing in the helper
depends on the answer today, but 6.0 promises the end.

## Where

On the branch `feature/session-uid-4a` the page `warden-core/src/main/session-helper/xnu-audit.md` has the exact
questions and which step of the proof rests on each. The proof itself is `sh_predicate.c`, its search over all orders
is the case `enumerator` of `test_predicate.c`.

## Task

Read the public XNU source at the release tag that belongs to macOS 26 and answer, with file and function:

1. Does a child enter the list of all processes and lose its "not yet referenced" mark in one locked step, and does
   its parent stay in the list until then?
2. Is `proc_listpids` one snapshot of the living and the dead under one hold of the list lock?
3. Does a process that is listed and has not exited always answer `PROC_PIDTBSDINFO`, also inside an exec and while
   one of its threads exits and another forks?

Then the five questions of the same file whose behaviour is measured already. Two shapes have no row on a real Mac and
get one: a process that exits on one thread while it forks on another, in a loop, and a payload process that `launchd`
started.

## Done when

- `xnu-audit.md` has the answer and the place in the source for each question, for macOS 26.
- For an answer that is no, the step of the proof is changed, with a case in `test_predicate.c` that is red without
  the change.
- `docs/macos-session-pool.md` on the branch says what the proof rests on.
