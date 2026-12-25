---
title: no launch on macOS uses a session account
area: macos
kind: gap
target: 6.0
breaking: yes
size: L
needs: [macos-session-accounts-guest-batches, macos-session-accounts-kernel-source-reading, macos-session-accounts-read-access, macos-session-accounts-write-access, macos-session-accounts-terminal, macos-session-accounts-setup-command]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

The helper can lease an account and run a program in it, and the launcher still starts the payload as the user. The
end of a session is decided by 64 random permissions that the launcher finds again in a listing of processes. That is
the way that can miss a child.

## Where

`OsSandboxedProcessLauncher`, `MacOsPayloadEnd` with its only implementation `MembershipPayloadEnd`,
`MacOsSessionTeardown`, `EndConfirmed`, `MacOsSessionOwner`, `MacOsSessionMetadata`, `MacOsCloseBounds`. On the branch
`KeeperSession`, `KeepAnswer` and `ReapAnswer` read what the helper says.

## Task

All of this in one change, so that there is never a release with two ways:

1. Check the installation before the proxy starts. After `REFUSED REVISION` check once more. A lost answer to `keep`
   is never asked again.
2. Lease the slot before the profile is built. Write slot and nonce into the session record before the start.
3. A new `MacOsPayloadEnd` asks the keeper: `TERMALL` for a stop, `CLOSE` for the end, and only `ENDED` counts as the
   end. When the keeper is lost, `reap` answers. `close()` waits for `ENDED` and not for the slot to become free.
4. Remove the membership: the marker files, `MembershipPayloadEnd` and the walks over descendants. The search by the
   old signature stays for one major version, only to end sessions that 5.0 left behind.
5. `SandboxLimits` gets the number of processes of a session, 256 by default. Its price is twice as many free process
   slots at the close.
6. The keeper is a child of the program and in its process group. Ctrl-C in the terminal ends it, and the slot then
   waits for the next lease or `reap`. Give it a group of its own or say so in the documentation.
7. A dead payload that nobody has collected keeps the slot from getting free. The monitor has to collect it.

The port keeper, the lease of the session directory, the shutdown hook and the order of the diagnostics stay as they
are.

## Done when

On a virtual Mac, through the public launcher, in all three terminal modes:

- A payload whose processes fork and exit in a chain, also behind eight `setsid`, is gone after `close()`, 10 of 10.
- A killed program and a killed keeper each lead to an end, and the next launch gets the slot.
- `launchctl submit`, a bootstrap into the account's domain and a service of an application bundle give no process
  outside the session. The same outside the profile gives one, else the row shows nothing.
- The Mach ports that the payload inherits give it no job and no service that its profile refuses. `b06/README.md` on the
  branch names this row as open.
- A session with the budget used up, and one more session than the Mac has room for, are refused by name.
- A Mac without a pool refuses the launch with the reason and the command that the public question gives.
- The time of a launch and of a close stands in the documentation, with the Mac it was measured on.
