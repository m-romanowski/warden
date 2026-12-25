---
title: on Linux the profiles of a session can stay loaded after its JVM is gone, until warden launches again
area: linux
kind: limit
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Some ends leave a session's directory, its lock and its profiles behind, with no process under them. The next launch of the same
user reclaims them. A machine that never launches again keeps them until a reboot, 46 KiB of kernel memory each, or 193 KiB with
a list of 214 denies. Nothing runs under them and they hold nothing up. What a caller sees is an entry in
`/var/lib/warden/sessions` and four names in `aa-status`. The ends that do it:

- the JVM ends with an open session or in the middle of a launch, by `SIGTERM`, `SIGKILL` or a plain exit. bwrap ends with it, the
  profiles do not. Measured in Ubuntu 26.04 for a `SIGTERM` during a launch. On macOS warden closes open sessions in a shutdown hook, on Linux
  it has none
- the policy load runs past `SandboxTimeouts.privilegedCommand`. warden then cannot know whether the kernel took the policy, and leaves
  the session to the sweep on purpose (`policyOutcomeUnknown`)
- a refused launch whose bwrap has not ended within its bound, for one because it waits on a file system that does not answer
- the policy helper is killed during an unload. What a killed load leaves is a task of its own,
  `linux-profiles-left-when-the-policy-helper-dies`

## Where

- `BwrapSandboxedProcessLauncher.releaseSession`, `BwrapSessionStore.abandon` and `sweep`, `BwrapSessionSweeps`
- `ShutdownHooks` and `MacOsSessionRegistry`, how macOS does it
- [linux-apparmor.md](../docs/linux-apparmor.md#the-session-policy-and-its-store)

## Task

1. Add a shutdown hook on Linux, **the maintainer decides, we recommend it**. It would close open sessions within a bound, as on
   macOS, and covers a normal exit and `SIGTERM`, the common cases. A hook must not hold the JVM longer than `SandboxTimeouts.shutdownWait`, and
   an unload costs a `sudo` call for each session.
2. For what no hook reaches, give an operator a way to reclaim without a launch, a method on the launcher or a documented command. It
   has to go through the same decision as the sweep and never remove the profiles of a live session.
3. Say in `docs/limits.md` which ends leave a session and what frees it.

## Done when

- A row sends `SIGTERM` to a JVM with an open session and one in the middle of a launch, and finds no session and no profile
  after it, or `docs/limits.md` states the limit and why it stays.
- A row frees a session that a `SIGKILL` left by the way of step 2 without a launch, and that way keeps a live one.
