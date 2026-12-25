---
title: it is not known how terminal programs behave under a session account
area: macos
kind: test
target: 6.0
breaking: no
size: M
needs: [macos-session-accounts-launch, macos-rows-never-ran-with-sip-on]
checked: v5.0.0
---

## Fact

OpenCode, Claude Code and other full-screen programs run under warden today as the user. Under a session account they
get another HOME, another owner of their files and a terminal that they may open by name. None has been started that
way.

## Where

`scripts/provision-macos-test-payloads.sh` installs OpenCode, of the others none, `scripts/verify-terminal.sh` and
the pages below `docs/measurements` hold the present results.

## Task

1. Provision OpenCode, Claude Code, Codex and pi at pinned versions, without a login.
2. For each, in `INHERIT` and `EMBEDDED`: it draws, takes keys, follows a change of the window size, stops with Ctrl-Z, comes
   back and leaves the terminal as it was. It comes back with `fg` of the shell in `INHERIT`, and in `EMBEDDED` once with the
   public resume and once with `fg` of an inner shell. Run the same outside warden as the control.
3. Start each with the state of a user and without it. HOME is the session's, so a login made earlier is not there.
   Say in the documentation how a caller gives a program its login: an environment variable, a granted file, or a
   broker.
4. Look at git in a repository that the payload made. It belongs to the session account, and the user's git reports a
   dubious ownership.
5. Do 2 once on a Mac with System Integrity Protection switched on. The task `macos-rows-never-ran-with-sip-on` says how to get one.

## Done when

- A row for each program and mode, with the version of the program in its output.
- What does not work stands in `docs/limits.md`, with what a caller can do.
