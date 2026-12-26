---
title: on Linux git does not work in a session when the machine has an /etc/gitconfig
area: linux
kind: gap
target: 5.1
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

*Measured* on Ubuntu 26.04 with git 2.53: with a file `/etc/gitconfig` on the machine every git command of a payload that reads its
configuration ends with `fatal: unknown error occurred while reading the configuration files`. Without the file, or with
`GIT_CONFIG_NOSYSTEM=1`, it works. The hosted Linux machines of GitHub have such a file, and so does a machine whose administrator
set a proxy or a `safe.directory` for everybody. The words do not name the file, so a user does not find the cause. A user file
`~/.gitconfig` that git may not read is passed over without an error, *measured* on macOS outside a session.

[limits.md](../docs/limits.md#what-the-sandbox-does-not-hold) states it with the ways out.

## Where

`AppArmorProfileGenerator`, the files under `/etc` that every session may read, and "What a payload loses on Linux" in
[major-version-notes.md](../docs/major-version-notes.md). `OsSandboxedProcessLauncherLinuxLoopbackScopeTest` sets the variable for git.

## Task

1. Look what the system configuration can hold that a payload must not see. A `url.<base>.insteadOf` or an `http.extraHeader` with a token is
   possible there.
2. **The maintainer decides** between a read grant for the file in every session, and leaving it to the caller. We recommend to leave it out,
   because of the token, and to set `GIT_CONFIG_NOSYSTEM=1` for the payload unless the caller names the variable himself.
3. Measure macOS too, where the system file of Apple's git and that of Homebrew lie elsewhere.

## Done when

A row on Linux runs git in a session while the machine has the file, and the item in `limits.md` goes or says what is left.
