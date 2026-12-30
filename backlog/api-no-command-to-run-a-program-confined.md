---
title: warden can only be used from a JVM program, there is no command that runs a program under rules
area: api
kind: gap
target: next
breaking: no
size: L
needs: [rules-cannot-be-read-from-a-file, api-none-mode-writes-both-streams-into-one-file, api-payload-reads-an-input-that-never-ends]
checked: v5.0.0
---

## Fact

warden is a library. To confine one program from a shell, a script or a tool in another language, a user has to write a JVM
program around it, as `examples/warden-example-simple` does. *Read*, and so is what such a command meets:

- `TerminalMode.INHERIT` works on macOS alone, when descriptors 0, 1 and 2 are terminals. Linux refuses it, because Ctrl-C would
  reach the JVM too. There a command brings a PTY of its own through `embeddedTerminal`, which needs kernel 6.9.
- `NONE` writes both streams into one file and gives no input, so a command in a pipe needs the two tasks named above.
- The API can ask a payload to end, with `destroy`, and has no method for another signal.
- On Linux an exit code cannot tell a payload that failed from one that never ran, see
  [linux-exit-code-of-a-payload-that-never-ran](linux-exit-code-of-a-payload-that-never-ran.md).

## Where

- `OsSandboxedProcessLauncher`, `SandboxedProcess`, `TerminalMode`, `HostTools`, [embedded-terminal-control.md](../docs/embedded-terminal-control.md)
- [linux-install-step-does-not-ship-with-the-library](linux-install-step-does-not-ship-with-the-library.md) for the setup of a machine
- `settings.gradle.kts`, `release.yml`, `fixture.documentation.rows` in `build-logic/build.gradle.kts` for the new module

## Task

1. Add a command such as `warden run --rules policy.json -- program arguments`. The arguments go on as they are, with no shell. Without
   rules, with a file it cannot read or on a refused launch the program does not run. It never looks for a file by itself, since a
   payload may have put one into the current directory.
2. The caller names the sandbox root, the current directory is no default. The payload gets the default variables and the names in the
   rules, never the whole environment. A value given as an argument is visible in the list of processes, say so.
3. With three terminals use the terminal, `INHERIT` on macOS and an own PTY on Linux. Otherwise pass input, output and errors through apart
   while the program runs, so a second log file is not enough here. warden's own lines go to standard error.
4. End with the program's exit code. A refusal of warden has a code and a line of its own, and the page says that a program can use this
   code too. An unknown exit code, or an end that `close` could not confirm, is never reported as 0.
5. INT, HUP and TERM become `destroy` and then `close`. Say what `kill -9` of the command leaves behind.
6. Take the host's tools from fixed absolute paths, never from `PATH`, with options to name others. A check says what a machine lacks.
   The command never does the install step itself. An `ASK` for a host is refused.
7. **The maintainer decides** how it is shipped: jars with a script and a JDK 25 of the user, the same with a bundled runtime, or one
   executable with no JVM, see [build-native-image-of-a-caller-never-tried](build-native-image-of-a-caller-never-tried.md). We recommend
   to begin with the first and to measure the start, since a command pays it each time.

## Done when

- On both systems rows start the command from outside: a denied read, a denied host, an exit code, a pipe on each stream, a
  full-screen program, an interrupt, and no process or profile of the session left at the end.
- The README shows it beside the library, or [decisions.md](../docs/decisions.md) says why warden stays a library alone.
