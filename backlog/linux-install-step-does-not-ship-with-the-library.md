---
title: the Linux install script is not in the library, so a user has to fetch the one that fits his version
area: linux
kind: gap
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Linux needs one install step for each machine, run as root, and again whenever the contract of the policy helper changes
(7 today). The script `scripts/install-apparmor-policy.sh` is only in the repository. A user who takes the jars gets a
refusal that names `scripts/install-apparmor-policy.sh`, a file he does not have. The README tells him to load it with
`curl` from the tag of his version. Taking another version ends in a refused launch (`OTHER_CONTRACT`), so a mistake is
loud, but each upgrade asks for the same care. Read in the code.

The script also takes `root` as the name of the user. On Linux warden refuses to launch as uid 0, so that machine is set
up for a user who can never launch, and the step says nothing. Read in the code.

## Where

- `AppArmorSessionPolicy.INSTALL_STEP`, `SandboxHostNotReadyException` and its reasons, `LinuxHostToolChecks` for uid 0
- `scripts/install-apparmor-policy.sh`
- README "Set up a Linux machine", `linux-apparmor-policy.md`, the table of refusals in `major-version-notes.md`

## Task

1. Refuse uid 0 in the script, with the reason.
2. Hand out the script of the library's own version. **The maintainer decides how**, we recommend a resource with a method that
   writes it to a path the caller names, because a file beside the jars does not reach a user of Gradle. warden itself must
   not run it with root rights.
3. Let the refusal name the command that works for the version that runs.
4. Keep that a user can read the script before he runs it, and that the installed helper is checked by its contract
   line.

A container that cannot reach the systemd of its host keeps sessions instead of releasing them, see "What will bite you"
in `linux-apparmor-policy.md`. Say in the result whether such a container needs a step of its own.

## Done when

- A program gets, from the jars or the release as decided, the script of its version, and a test holds that it is byte for byte
  the one in `scripts/`.
- A test holds that every refusal about the installation names a step this user can do.
- The script refuses `root`, held by a row.
