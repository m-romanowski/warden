---
title: a payload cannot make POSIX shared memory or a named semaphore on either system
area: sessions
kind: limit
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

`shm_open` and `sem_open` are refused inside the sandbox: `EACCES` on Linux, `EPERM` on macOS, where System V objects are
refused as well. Measured on Ubuntu 26.04 and macOS 26, December 2026. Programs that divide work between processes this way
fail, Python's `multiprocessing` and browsers of the Chromium family among them. The error names nothing that leads to warden.

[limits.md](../docs/limits.md#what-the-sandbox-does-not-hold) states it.

## Where

- Linux: `/dev/shm` is a file system of the session, made by bwrap (`BwrapArgvGenerator`), and the profile of
  `AppArmorProfileGenerator` opens nothing in it
- macOS: the bootstrap of `SeatbeltProfileGenerator` has no allow for POSIX IPC and denies the System V calls by number
- `IpcIsolationKernelEnforcementTest`, whose rows hold that no object is shared between the host and a session or between
  two sessions

## Task

1. **Linux:** measure whether a caller's own `ALLOW` with `READ` and `WRITE` over `/dev/shm/**` is enough, for
   `shm_open` and `sem_open` apart. Expect it to fail for `sem_open`: glibc makes a semaphore under another name and
   gives it its own by a hard link, and no allow of warden carries the link letter
   (`grantsNoLinkPermissionForAnyAccessKindsTheCallerCanName`). Then it needs a clause of warden's own, for links
   inside `/dev/shm` alone.
2. Grant it without a rule, **the maintainer decides, we recommend it**: the directory is private to the session, so nothing
   is shared by it. Leave the grant out when the caller mounts the host's own there, see
   `linux-mount-of-the-hosts-shared-memory`.
3. **macOS:** the names are shared by the whole machine. Look for an allow that covers only names of the session, by a
   prefix for example, and measure whether a payload can be held to it. Without one the refusal stays.
4. Correct `limits.md`, with a row in the table under "Forced differences between the platforms".

## Done when

- A Python program with a `multiprocessing` lock runs on Linux, and every row of `IpcIsolationKernelEnforcementTest`
  stays green. Or the maintainer declined the grant, and `limits.md` names the rule that a caller writes.
- For macOS the same, or the sentence in `limits.md` stays.
