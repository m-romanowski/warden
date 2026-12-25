---
title: it is not known whether macOS decides a group entry by the groups of the process or by the directory
area: macos
kind: question
target: 6.0
breaking: no
size: S
needs: []
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

A session account needs write access to a workspace of the user. The favoured way gives each workspace a group of its
own and gives a session exactly the groups of its workspaces, with `setgroups` when the helper drops to the account.
That works only when the kernel judges an access entry for a group by the list of the process and not by the
membership in the directory service. No measurement has told the two apart: in every one so far the group of the
process was the primary group of the account as well.

## Where

`macos-session-accounts-write-access` rests on the answer. The drop to the account is in `session-drop.c` and
`drop_holds` of the helper on the branch `feature/session-uid-4a`. `drop_holds` accepts exactly one group today.

## Task

On a virtual Mac with macOS 26, with two hidden test users and a real group X, a directory at 0700 and a file at 0600
of the user, both with an entry for X. Use a new file and a new user for each part, since the kernel keeps answers per
file, and prove with `stat` that the path is reached.

1. The process has {G, X}, the directory does not know the user as a member of X. Expected: the file reads.
2. The process has {G}, the directory knows the user as a member of X, both caches are flushed. Expected: refused.
   Beside it a second member of X with the ordinary groups of a login reads the same file. Without that a refusal can
   mean that the membership has not arrived yet.
3. As 1, with a flush of both caches while the process lives.
4. 16 groups are accepted and the last one counts, 17 are refused.
5. Under the profile of a session a file is made in a directory whose entry for X is inherited: by a plain create, a
   rename into it, a copy with `cp -p`, and with an access list given at creation. Which of them carry the entry, and
   can a second session with X write?

This needs nothing of the pool and can run before every other task. Drop to the user in the order of the helper: `setgroups`, `setgid`, `setuid`.

## Done when

The five answers stand in `macos-session-accounts-write-access.md` with the system and version, and that task names
the way it takes. When 1 or 2 is not as expected, the other way is to add the new account to each group in the
directory at every lease, one write for each workspace, and that has to be measured for its time.
