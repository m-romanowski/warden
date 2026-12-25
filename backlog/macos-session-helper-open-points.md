---
title: small faults are left in the macOS session helper
area: macos
kind: cleanup
target: 6.0
breaking: no
size: M
needs: [macos-session-accounts-branch-onto-release]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

None of these gives a payload a way out, and none was met by anybody. All were read in the
code of the branch, point 2 not to its end. The
program is setuid and not released yet, so they are cheap now and need a new revision later.

## Where

`warden-core/src/main/session-helper` and its tests on the branch `feature/session-uid-4a`. Each point names its
function or case.

## Task

1. `accept_connection`: when `accept` fails because the Mac has no free descriptor, the listener stays ready and the
   loop runs without a pause. Wait before the next try.
2. `session_commit` lets a child write the slot record. The child inherits the open `identity.lock`, and `flock` does
   not part two processes that share one open file. Find out whether the keeper can take the lock while that write
   runs. If so, open the file again in the child.
3. `keep` ends without a word when it cannot switch its input to non-blocking after the slot was leased. The slot then
   waits for the next lease. Say why.
4. `refuse_now` writes a refusal with one attempt. Behind a full pipe the answer is lost and the program sees an end
   without a reason.
5. `cb_read_bsd`: an answer of `proc_pidinfo` that is shorter than its structure is reported as error 0. Use `EIO`, as
   `list_uid` does. `hop` in `pool-directories.c` sets `EPERM` for a wrong owner, so the message names an error that no call gave.
6. Cases that no fault has turned red: `unlisted-placeholder-not-own`, `probe-before-close`, `termall-terms`,
   `measured-selftest-passes`, the `OPEN` answers of `reap`. Add one fault for each, and one that keeps the search of
   the case `enumerator` from seeing a payload process that is alive.
7. `engine.pl`: a step of root that ran out of time ends with 124 and counts as an ordinary step. It has to count as a
   failure.

## Done when

Each point has a case that was red without its change, or is struck here with the reason. The sources then get their
digest and binaries once, not once for each point.
