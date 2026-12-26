---
title: three things a caller can meet on Linux stand on no page
area: docs
kind: gap
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

- **The payload starts in `HOME` and not in the working directory** when the sandbox root is spelled through a symbolic link
  and the directory is named by its resolved name, or by none at all. bwrap looks for the resolved name, and inside the
  sandbox only the name as written exists. A user meets it where `/home` is a link. *Held* by
  `StartDirectoryEnforcementTest.linkedRootsResolvedNameLeadsToTheHomeHoweverTheDirectoryIsNamed`.
  [decisions.md](../docs/decisions.md) says why warden does not choose the directory itself and points to the limits page,
  which does not have it.
- **A session has the kernel's own limits for message queues and System V objects**, not those the administrator set on the
  host, because it has an IPC namespace of its own. A program that needs a raised `fs.mqueue.msg_max` fails. *Read* from the
  behaviour of the kernel, not measured.
- **Whether a program may restrict itself further with Landlock.** warden installs no seccomp filter, so
  `landlock_create_ruleset`, `landlock_add_rule` and `landlock_restrict_self` are open to a payload. An embedding
  application builds on that and *reported* it. No page promises it and no row would notice its loss.
  The right for TCP connects does not cover MPTCP, and TCP Fast Open passes it on kernels without the fix of July 2026
  (*reported* on the kernel's list, seen on 7.0.11).

## Where

[limits.md](../docs/limits.md) with "The directories above an exception", and
[linux-apparmor.md](../docs/linux-apparmor.md) with "What bwrap owns, and what the profile owns".

## Task

1. Write the first into the limits page with the way out: give the sandbox root with `toRealPath()`.
2. Measure the second with `mq_open` and a `mq_maxmsg` of 11 on a machine with `fs.mqueue.msg_max=64`, inside and outside,
   then one sentence.
3. The maintainer decides whether Landlock inside a session is a promise, we recommend it. If it is, add a row: a
   payload restricts itself and is then refused a file that the rules grant, with a read before it as the control.
   Promise that the three calls are open and not what the kernel holds by them. Measure MPTCP and TCP Fast Open on Ubuntu
   26.04 before a page recommends the right for ports.

## Done when

Each of the three has a sentence and a row, or the sentence says that no test holds it.

## Rejected

Choosing the start directory in place of bwrap. Three attempts each differed from bwrap's own choice in another case.
