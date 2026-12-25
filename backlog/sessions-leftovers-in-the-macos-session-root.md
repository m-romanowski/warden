---
title: some leftovers in the macOS session root are never cleared, and some of them refuse launches for good
area: sessions
kind: gap
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Every launch sweeps `warden-sessions` in the user's temporary directory and takes away what a dead JVM left. Five shapes
get past the sweep. *Read* in the code, none was seen in use. Each needs a JVM that dies in a short window, or a file that
a program of the user put there.

| left behind | what the next launches do |
| --- | --- |
| a `ws-` directory with neither `m-owner-v1` nor `m-owner-staged` | nothing and no line. It stays for good. A JVM leaves it when it dies after the root lock is released and before the tree is deleted |
| a record that says `active` and whose marker files are gone | "Cannot reclaim" at every launch, and every launch with a `controlPlaneHint` is refused, because the ports of that session cannot be read |
| `m-root-lock` with a mode other than 0600 | every launch is refused. The lock is created and then given its mode, so a JVM that dies between the two under a umask that takes bits from the owner leaves it |
| a regular file named like a session | every launch with a hint is refused |
| an `m-owner-v1` that is no regular file | nothing and no line, and a hint is not refused either |

The second shape comes from the order in `MacOsSessionOwner.removeOwnershipFiles`, which deletes the markers before the
record. The delete also runs after a failed `retire`, so the record may still say `active` then.

## Where

- `MacOsSessionStore.sweep`, `MacOsSessionOwner.removeOwnershipFiles` and `retire`
- `MacOsSessionTeardown.deleteTheDirectory`, which waits for the ports and not for `RETIRED`
- `MacOsSessionRootLock.open` and `madePrivate`, `SessionSocketDirectory.deleteAbandoned`
- Rows: `MacOsSessionStoreTest`, `MacOsSessionRootLockTest`

## Task

1. Delete the directory only once the record is retired, or delete the record first. Then no crash leaves an active record
   without its markers.
2. Let a sweep that took the root lock without waiting delete a `ws-` directory without any record. Under the root lock no
   launch of this release is between making the directory and its record. Look first at what an open session of an older
   release has there, and at a close that has just deleted its record and still deletes the directory.
3. Make the root lock under a name of its own, set its mode, and rename it to `m-root-lock` with `RENAME_EXCL`, as
   `MacOsSessionLease.publishAs` does. A link would leave two names after a crash, and `verifyStatus` takes one alone. A launch
   that loses the race takes the other's file, and the sweep deletes a staged one that a crash left.
4. Decide for the two foreign shapes: a line that names the path and says to remove it, and the same answer for a hint in
   both.

## Done when

A row for each shape: the leftover is gone after one launch, or the refusal names the path and what to do with it.
