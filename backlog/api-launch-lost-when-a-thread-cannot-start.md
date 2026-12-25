---
title: a thread that cannot be started loses a running payload, a kill or a helper process
area: api
kind: bug
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

When the machine or the user is out of threads, `Thread.start` throws an `OutOfMemoryError`. Four places do not survive it.
*Read* in the code, not measured. It takes a machine at its limit, and that is when a caller wants to know what still runs.

- **The launch on macOS, after the payload started.** `SessionOutbox.handOver` starts the thread that delivers later
  lines. `launchInSession` calls it after `teardown.handOver()` and outside every try. If it throws, the caller gets an
  `Error` and no `SandboxedProcess`, and the payload runs in its sandbox until the JVM ends. This thread is virtual, so its
  start fails only when the JDK's scheduler has to add a carrier thread and cannot (read in JDK 25).
- **`SessionOutbox.handOver` itself** sets `drainer` before `start()`. After a failed start the outbox believes it has a
  drainer, so a second call does nothing and queued lines stay queued.
- **The end after a lost port keeper.** `MacOsSessionTeardown.actOnTheEndedKeeper` marks the act as done and then starts
  the thread that ends the session. After a failed start nobody tries again, and the payload runs on without the
  protection of its port.
- **The privileged command on Linux.** `PrivilegedCommandInput.start` and `PrivilegedCommandOutputDrain.start` start their
  threads after the `sudo` process runs. A failed start leaves that process waiting for its input until the JVM ends.

## Where

The classes above, all in `warden-core`. How it is done where it is right: `ControlPlaneRelay.start` closes both
listeners when a loop thread cannot start, held by
`ControlPlaneRelayDiagnosticsTest.loopThreadThatCannotStartClosesBothListenersEndsTheOtherAndThrows`. The seam for a thread that
refuses to start exists as `OutboxSeams.drainers`.

## Task

1. In the launch, treat a failed `handOver` as a failed launch: end the session, then throw the `Error` with what the
   cleanup reports suppressed onto it. The failure path of `launchInSession` already does that for an earlier failure.
2. Set `drainer` only once its start returned, or take it back.
3. Give the act on a lost keeper back when its thread did not start, or run it on the watching thread.
4. End the privileged process when one of its two threads cannot be started. The drain starts first, so a load has got none of
   its text by then. The `Error` itself comes out for a load and an unload: a failed unload keeps the session for a later sweep already.
5. Read the other thread starts in `warden-core` for the same order, first a process or a mark, then the thread. Known are:
   `PortKeeperWatch.arm` sets `events` first, so no later keeper is watched, and `SandboxProxyServer.stopWithinItsBound`
   needs a new thread to stop the proxy. `BrokeredExchanges.startCounted` and `BrokeredExchange.startUpload` count a live call
   before its thread starts, so the count stays when it does not.

## Done when

One row for each of the four, with a thread that refuses to start: no payload and no `sudo` process is left, and the
caller sees the `Error`.
