---
title: a session account cannot write the user's workspace, and the way to allow it is not decided
area: macos
kind: gap
target: 6.0
breaking: yes
size: L
needs: [macos-session-accounts-group-credential, macos-session-accounts-read-access]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

Every existing file of a workspace belongs to the user. An account that is new for each session has no entry on any of
them, so entries for the account would have to be written on the whole tree at every launch. 20000 files took 3.4 s
(measured, macOS 26). Worse, the payload shapes that tree: it can place links, types and access entries so that a
launch which reads them refuses or grants too much. Four versions of such a walk were written and each had a new case
of this kind.

## Where

`macos-session-accounts-read-access` for everything outside a workspace. The groups of a session are set in
`session-drop.c` on the branch. `SandboxLaunchRequest` and the rule types of `warden-api` for the caller's side.

## Task

**Favoured way, reviewed and not built:** a workspace is registered once. It gets a group, and one walk before the
first session places inheritable entries for the group and for the user. A session gets the groups of its workspaces
and nothing is read at a launch. It costs a promise: a `WRITE` rule has to lie inside a registered workspace. **The
maintainer decides that before the work begins.** Then:

1. The registry, held by root: path, device, inode and group of each workspace. None inside another, and a changed
   device or inode refuses.
2. The first walk: no link followed, no other volume entered, a file with a second hard link left out, entries added
   behind the existing ones, everything left out named in a report. It never refuses because of what it finds. A
   second run takes in what was moved there later.
3. The end of a registration deletes the group, so its entries on moved or copied files mean nobody any more.
4. The helper takes only groups of the registry, at most 15 for a session.
5. The step in the public API, with a typed refusal for a rule outside every workspace.

The groups of a session need new lines of the protocol, so a new protocol number, together with those of `-read-access` and
`-terminal` where possible.

## Done when

- A payload edits, creates, renames and deletes in a workspace, a second session goes on with the result, and the user
  can remove everything.
- The median of 20 launches over a workspace with 100000 files is less than 0.5 s above the one over an empty workspace. A
  walk would take about 17 s.
- A payload that fills its workspace with links and entries of its own changes no later launch, held by a row.
- A store that shares files by hard links, as pnpm has one, is not opened for writing.

## Rejected

- A walk at every launch, see above. One group for all workspaces: each session could then read the files of all
  others.
- Handing open files to the payload: ordinary programs open files themselves. A mounted view: other paths than the
  user's, and a server that runs as root. A copy that is written back: the user sees no change while the session runs.
