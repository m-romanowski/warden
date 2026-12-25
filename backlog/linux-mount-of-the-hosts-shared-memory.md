---
title: a mount of the host's /dev/shm or /dev/mqueue ends the IPC isolation of a Linux session without a word
area: linux
kind: gap
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Each Linux session has an IPC namespace and a `/dev/shm` of its own, so its shared memory, semaphores and queues meet
nobody else's. A caller who declares a `PathMount` of `/dev/shm` or `/dev/mqueue`, or of one object in them, or takes
one of the two as the sandbox root, together with a rule that allows the path, gives the payload the host's objects
back. The launch accepts it, and no page and no message says what it means. Read in the code, not measured.

Only the caller can do that, the payload cannot. He may even want it, for a program that shares memory with one outside.

## Where

- `BwrapArgvGenerator.rejectIfItShadowsThisGeneratorsOwnSetup` with `RESERVED_PATHS`. It refuses `/dev` and what lies
  above it, and not what lies below
- `PathMount`, `SandboxLaunchRequestBuilder` for the Javadoc
- "What bwrap owns, and what the profile owns" in [linux-apparmor.md](../docs/linux-apparmor.md#what-bwrap-owns-and-what-the-profile-owns)

## Task

State it at `PathMount` and on the page: a mount of `/dev/shm` or `/dev/mqueue`, or of an object in them, shares the host's
objects with the payload. Say that a directory below `/dev/shm` does not. The name of an object holds no slash, so none lies
in it, and `BwrapArgvGeneratorTest` and `ExceptionAncestorNamespaceEnforcementTest` mount such directories.

**The maintainer decides whether a refusal follows in a major release**, we recommend none, since a caller may want the sharing. It
would be a task of its own: `PATH_TAKEN_BY_WARDEN` for a mount and a sandbox root at both paths and a mount of an object in
them. The same file system mounted under another name escapes a check of names, a comparison of the device finds it.

## Done when

The Javadoc and the page say it, and a row shows that the host's shared memory is reached through such a mount and not without.
