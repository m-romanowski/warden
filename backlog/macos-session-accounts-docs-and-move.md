---
title: the documentation describes a macOS session that runs as the user
area: macos
kind: gap
target: 6.0
breaking: no
size: M
needs: [macos-session-accounts-launch, macos-session-accounts-terminal-programs]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

`docs/macos-session-ownership.md` explains the 64 markers, `docs/limits.md` begins with two statements that 6.0 makes
false, and a user of 5.0 finds nothing about what he has to do. The page about the pool on the branch was compared
with the sources only in part.

## Where

`docs/major-version-notes.md`, `macos-session-ownership.md`, `macos-seatbelt.md`, `limits.md`,
`embedded-terminal-control.md`, `decisions.md`, the README, and on the branch `docs/macos-session-pool.md`.

## Task

1. **The move from 5.0**, first in `major-version-notes.md`, as steps: end every session, raise the version, run the
   printed install command as an administrator for each user, start the program again, register the workspaces, look
   at every HOME, TMPDIR and `kill`.
2. What behaves differently without a refusal: `id` and `whoami`, the owner of new files, HOME and TMPDIR, files in a
   granted directory that only the user may read, `cp -p` and `tar -xp`, the embedder's own `kill`, the number of
   sessions at once.
3. Write `macos-session-ownership.md` anew around the account. The markers go into `docs/measurements` as history.
4. Take the two statements out of `limits.md` and put in what the overview says is not promised.
5. Compare `macos-session-pool.md` with the sources: both tables of messages, the table of releases, the exit
   statuses. Turn its list "Claims with no test behind them" into rows or leave each with its reason. Remove "No
   launch of warden uses the pool yet".
6. For an administrator: the history has to be backed up, and an older copy gives numbers a second time.

## Done when

- Somebody who has never seen the pool moves a program from 5.0 by the page alone, on a Mac without a pool.
- No page says that the payload runs as the user on macOS, and the check of documented rows passes.
