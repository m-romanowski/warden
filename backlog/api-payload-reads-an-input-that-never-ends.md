---
title: a payload that reads its standard input waits for ever, because nobody can write to it or end it
area: api
kind: gap
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

In `TerminalMode.NONE` descriptor 0 of the payload is a pipe. warden holds the writing end, writes nothing and does not
close it before the close, and `SandboxedProcess` has no method that gives it to the caller. So a program that reads its
input when it is no terminal, such as `cat`, a formatter or a command-line tool that takes a prompt from a pipe, never
gets a byte and never the end. It hangs until the caller's own timeout. Read in the code on both systems, and
`linux-apparmor.md` states it for Linux.

A caller can put `< /dev/null` or a file into a shell line of his own. He has to know that he needs it.

## Where

- `SandboxProcessIo.configure`, which sets output and error and leaves the input to the default of `ProcessBuilder`
- `SandboxedProcess`, `SandboxLaunchRequest`, `SandboxLaunchRequestBuilder`
- Linux: the release gate and the rows about bytes on the input in `linux-apparmor.md`, such as
  `payloadReadsExactlyTheBytesWrittenToItsInputRightAfterTheLaunchReturned`
- macOS: the session monitor, which starts the payload with the input it was given

## Task

1. Let the request ask for an input: nothing (`/dev/null`), a file, or a stream that `SandboxedProcess` hands out and
   the caller closes. A new method of that interface needs a default, since callers implement it, and a new component of
   the request needs the present constructor kept beside the new one, as `FilesystemRule` does. A record pattern of a
   caller has to change, the release notes name it. A file is opened by warden, and the payload reads it whatever the
   rules say, so say that in the documentation of the method.
2. Say what a close does with a stream that is still open.
3. Keep that no byte on the input lets the payload start, and that `INHERIT` and `EMBEDDED` stay as they are.
4. Making `/dev/null` the default is right for most callers and breaks some: a program that serves until its input ends
   would stop at once. So leave the default as it is here, say it in the documentation of `NONE`, and put the change
   into the list of the next major release.

## Done when

On both systems a row runs `cat` with nothing as its input and sees it end with status 0, and one writes to the stream,
closes it and reads the same bytes and the end from the payload.
