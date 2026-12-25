---
title: a session account cannot open the user's terminal or be signalled by the monitor
area: macos
kind: gap
target: 6.0
breaking: yes
size: L
needs: [macos-session-accounts-branch-onto-release]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

A terminal belongs to the user with mode 0620. The payload can use the descriptor it was given, and it can open
`/dev/tty`, but opening the terminal by its name is refused (measured, macOS 26). Programs that use libuv open it by
name and else write in blocking mode. The monitor and the program of an embedder run as the user and may not signal
another account, so their `kill` of the payload or its group gets `EPERM`.

## Where

`TerminalMode`, the monitor `macos-session-monitor.pl`, `MacOsSessionControl` and `MacOsSessionProcess`
in `warden-core`, [embedded-terminal-control.md](../docs/embedded-terminal-control.md). In the helper on the branch
the slot record has an unused `tty` line.

## Task

1. Find out first whether macOS 26 takes an access entry on a terminal device. When it does not, give the terminal the group of
   the launcher for the time of the session and put group and mode back, both recorded as in 2.
2. The monitor names the terminal to the keeper by path, device number and inode. The keeper takes `acl.lock`, checks all
   three, **writes the entry into the slot record and syncs it, and only then adds it**, one for the session account. Then it
   checks again. At the end it removes exactly this entry and after that its line in the record.
3. A lease removes an entry that the record of a killed keeper names. One that was recorded and never added is no error.
4. Signals to the payload or a group go through the keeper, one signal to each listed member. `SIGCONT` inside the
   same terminal session works without it (measured).
5. `EMBEDDED`: the state of the root process is read without rights over it, and the documentation says that the
   embedder's own `kill` is refused.

The terminal and the signals need new lines of the protocol, so a new protocol number, together with those of
`-read-access` and `-write-access` where possible.

## Done when

With a small test program instead of a real launch:

- Opening the terminal by name works in `INHERIT` and `EMBEDDED`. After the end, and after the program was killed, no
  terminal has an entry left.
- Two sessions on one terminal: the end of one leaves the entry of the other.
- `destroy()` reaches every process of the session, and its handlers run. Ctrl-C, Ctrl-Z, `fg` and a change of the
  window size work.
