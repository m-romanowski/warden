---
title: every session on Linux leaves some kernel memory behind that only a reboot frees
area: linux
kind: limit
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

When an AppArmor profile is removed, the kernel keeps about 15 inodes of its AppArmor file system and some slab memory that it
cannot reclaim. Measured on Ubuntu 26.04, kernel 7.0.0-42, November. The amount grows when the profile was used before its removal, and it
is largest through a stacked label, which is how a payload runs. warden loads profiles for each session and removes them at its end,
so with the three profiles of that time a session left about 125 KB and 45 inodes. Now a session loads four, with the caller's
rules split over two of them, and the number was not measured again. Loading and removing one plain profile that nothing ran under cost about 1 KB, so the
use of a profile is what counts.

A machine that starts ten thousand sessions between two reboots lost more than 1 GB by those numbers. A test guest with
6 GB ended a Gradle run for want of memory after a day of kernel rows, with 2.6 GB of slab that cannot be reclaimed. Which part
of that came from sessions and which from other namespaces and mounts of the rows is not known.

[limits.md](../docs/limits.md#what-the-sandbox-does-not-hold) states it, with the number of three profiles. The memory named in
`docs/linux-apparmor.md` is that of a loaded session, not of one that ended.

## Where

- `scripts/install-apparmor-policy.sh`, `load` and `unload`, for the profiles of a session
- `SUnreclaim` in `/proc/meminfo`, `/proc/slabinfo` for the `lsm_inode_cache`, `inode_cache` and `dentry` lines
- [linux-apparmor.md](../docs/linux-apparmor.md#the-session-policy-and-its-store)

## Task

1. Measure in a freshly booted guest: `SUnreclaim` and the slab lines before and after 100, 200 and 400 real sessions, with an empty
   list and with a list of 200 denies. Then the same number of loads and removals of one plain profile without warden, once unused and once
   with a process under it, and of `bwrap` sessions without a profile. That tells which part is AppArmor's, bwrap's and warden's.
2. Correct the number in `docs/limits.md` for a session of today, with the system it was measured on.
3. Prepare a report for the distribution or the kernel with the plain-profile case, which needs no warden. Sending it is the
   maintainer's decision.

## Done when

- `docs/limits.md` gives the number of a session with four profiles.
- The report stands in the issue tracker of the distribution, or the task says why not.

## Rejected

- **One set of profiles kept loaded and used again by later sessions.** Not built, because it raises who loads it, who removes it
  last and what a crash leaves, see [decisions.md](../docs/decisions.md#the-denies-compile-in-a-profile-of-their-own).
