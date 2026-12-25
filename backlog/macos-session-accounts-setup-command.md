---
title: the library cannot give an administrator the command that installs the session pool
area: macos
kind: gap
target: 6.0
breaking: yes
size: M
needs: [macos-session-accounts-branch-onto-release]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

The branch checks the installation in Java and has a text and a command for each state, but nothing calls the check,
and nothing writes the files that the command names. An administrator has to take them out of the jar by hand. The
texts are strings of an internal type, so a program could only show them and not act on them.

## Where

On the branch: `MacOsSessionPoolContract`, `PoolSetupRefusal`, `SessionPoolCommand`, `HostSetupDirectory`,
`session-pool/setup-stub.pl`, and "Where the scripts are" and "What a user sees" in `docs/macos-session-pool.md`. In
the release: `SandboxHostNotReadyException` and `SandboxHostNotReadyReason`, which Linux uses for the same purpose.

## Task

1. Write the bundle from the jar into the host-setup directory, a new directory for each digest, and use one that is
   there only when its digest fits. The stub copies it and compares the digest again before root runs anything.
2. Make a missing or unfit installation a `SandboxHostNotReadyException`. A launch throws it only from
   `macos-session-accounts-launch` on, or every Mac without a pool would be refused for nothing. Use the reasons that exist where they
   fit, and add one only where a program has to act in another way: the program is too old, every launcher has to be
   uninstalled first, a slot has to be repaired. Give the command as a list of arguments and not only inside the
   message.
3. Add a public question that runs the same check without a launch, on both systems. It throws wherever the launch
   would throw, also when the check itself could not run.
4. A process that was started before the install does not have the group yet. Its refusal says that it has to be
   started again and gives no command.
5. No protection of the jar or the class path: `docs/limits.md`, "What the host runs later", says why.

## Done when

- On a Mac without a pool the question throws, the printed command installs the pool as it stands there, and the same
  question passes after a new start of the program.
- One changed byte in the written bundle refuses before a step of root, and nothing below `/private/var/warden`
  changes.
- Each reason has a row on a fake host.
