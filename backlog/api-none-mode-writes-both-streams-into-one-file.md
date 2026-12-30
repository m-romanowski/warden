---
title: a payload without a terminal cannot give its caller stdout apart from stderr
area: api
kind: gap
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

In `TerminalMode.NONE` stdout and stderr go into the one `logFile` of the request. A caller that reads a program's result
from stdout gets its warnings mixed in, in no fixed order. An embedding application *reported* the need. It has to wrap the
command in a shell that redirects one stream, which needs a writable path inside the sandbox.

The file also has no bound, so a payload can fill the disk of the host.

## Where

- `SandboxProcessIo.configure`: `redirectErrorStream(true)` and `redirectOutput(logFile)`
- `SandboxLaunchRequest`, `SandboxLaunchRequestBuilder.logFile`
- On macOS the process that inherits the streams is the session's monitor, on Linux it is bwrap

## Task

1. The maintainer decides between a second file and a stream, we recommend the file. It is the smaller step and keeps
   what the log file has today: it needs no thread of the host, and it survives a close and the end of the JVM.
   A file is not enough for [api-no-command-to-run-a-program-confined](api-no-command-to-run-a-program-confined.md), which passes
   both on while the program runs.
2. Decide what happens at a bound. It must not block the payload and must not end it without a word. Cutting with one line
   in the diagnostics is a candidate. A plain file redirect cannot be bounded, so a bound needs a reader in the host, and
   that takes a thread, descriptors and a share of the budget for each session. The maintainer decides, we recommend
   to leave the bound out and state it.
3. Add the setting beside `logFile`. Without it everything stays as it is. `SandboxLaunchRequest` is a public record, so keep
   its present constructor beside the new one, as `FilesystemRule` does. A record pattern of a caller has to change, the release
   notes name it.
4. Say in the Javadoc that the content comes from the payload and proves nothing.

## Done when

A row on both systems writes to both streams and finds each in its own place, also what a child wrote after the root ended,
and a request without the setting still gives one file. A row holds the bound, or the Javadoc says that there is none.
