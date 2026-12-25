---
title: a session account cannot read what the rules grant when only the user may
area: macos
kind: gap
target: 6.0
breaking: yes
size: L
needs: [macos-session-accounts-branch-onto-release]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

Seatbelt can allow a path, and the file system still refuses it: a home directory is 0750, many files are 0600, and
the session account is neither owner nor member. The helper leases an account and starts a program in it, but it gives
the account no access. HOME and TMPDIR of the user are out of reach as well.

## Where

On the branch: the state `leased` in `sh_state.c`, the slot record in `sh_slot.c`, `acl.lock` in the directory of a
launcher. The keeper takes an `ACL` request that holds limits alone and refuses one with a path (`sh_ready.c`). In the
library: `SeatbeltProfileGenerator`, `SandboxLaunchRequest`, `SessionSocketDirectory`.

## Task

1. **Entries for one session.** The program sends the keeper a list of paths, and the keeper adds an entry for the
   session account: search on each directory above a granted path, read on a file that is granted by itself. It checks
   that the user owns the object, follows no link, writes the entry into the slot record before it adds it, and
   removes it at the end by the object's number, not by its path.
2. **A granted directory gives list and search on its directories and never a file read.** So a 0600 file inside stays
   closed unless a rule names it. Say at the launch which granted files the account cannot read, and refuse nothing
   because of it.
3. **What the payload wrote decides nothing.** A file copied or moved out of a workspace keeps its entries, links
   included. No type, link, owner or entry found there may refuse a launch or lead an entry to another file.
4. **The session's own directories.** `home`, `tmp` and `sock` of the slot become HOME, TMPDIR and
   `WARDEN_SOCKET_DIR`. A HOME that the caller sets stays his. `home/.gitconfig` allows repositories of another owner.
5. **New denies in the profile**, behind every rule of the caller: no setuid or setgid bit anywhere, no change of
   access lists, flags or owner in what the session may write. Without them a payload leaves a program that runs as
   its account outside every sandbox, or a file that the user cannot remove (measured on macOS 26, both). They beat a
   rule of the caller, so **the maintainer decides, we recommend them**, and `docs/decisions.md` names them.

At most 512 entries for a session, and 128 entries on one object, which is the limit of macOS. The list of paths needs new
lines of the protocol, so a new protocol number, together with those of `-write-access` and `-terminal` where possible.

## Done when

- A payload reads a granted file below a home of 0750, and a 0600 file in a granted directory stays closed with a
  refusal of the file system.
- After the end, after a killed keeper and after a renamed directory no entry of the session is left, seen with `ls
  -le`.
- `cp -p` and `tar -x` of a payload do what `docs/limits.md` says about them.

## Rejected

- Lasting entries for the group of the launcher: every later session could then read what one session was granted
  (measured).
- Running the payload with the user's own rights in part: the end of a session could not be proved any more.
