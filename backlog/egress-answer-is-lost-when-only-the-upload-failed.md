---
title: a client reads 502 in place of the origin's answer when the origin resets the upload
area: egress
kind: limit
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

An origin may answer before it read the whole upload, with a 413 for example, and then reset the connection. For plain
HTTP through warden's proxy Jetty's client fails the whole exchange on that reset, the parsed answer included. When
nothing was written to the client yet, it gets 502. warden's line names both: `refused=502 the origin answered 413 and
then the upload to it failed`.

In 200 runs for each client, with a 413 and 256 KiB, on Ubuntu 26.04 and macOS 26, clients lost 21 to 42 answers on
Linux and 7 to 17 on macOS over the TCP listener. Without the proxy they lost none. `network-egress.md` states the limit
and the numbers. A client that shows "too large" to its user shows "bad gateway" instead.

What happens to an answer that is already under way or whole is the task `egress-early-answer-closes-connection`, and what its
line says then is `egress-line-blames-the-client-for-the-origins-reset`.

## Where

`SandboxForwardProxyHandler.onServerToProxyResponseFailure`, `answeredBeforeTheUploadFailed` and the response listener. Row:
`SandboxProxyWrittenAnswerTest.namesTheStatusTheOriginAnsweredBeforeTheUploadToItFailed`.

## Task

1. Compare two ways for the lost answer: pass the parsed status on with an empty body and `Connection: close`, or a
   change in Jetty's client that lets the answer finish. The first one has to say in the head or in the line that a body
   is missing.
2. The maintainer decides whether an answer without its body is better than the 502. We recommend it, with the missing body said.

## Done when

The client of a 413 with a reset reads 413 in every one of 200 runs on both systems. Or it stays as it is, and network-egress.md
says which ways were tried and why neither is taken.
