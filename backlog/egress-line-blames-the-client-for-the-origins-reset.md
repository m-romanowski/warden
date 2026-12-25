---
title: when an origin resets the upload during its answer, the line says that the client's connection ended
area: egress
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

For plain HTTP the proxy names the side that ended an exchange. When the upload to the origin fails while an answer is under way,
`UntypedRequestContent.fail` hands the failure to the client's request, and Jetty's server fails the write that is pending. The line
then reads `failed-after-head 200 the client's connection ended`, although the origin ended it. Somebody who looks for the cause looks
at the wrong side. *Read* in the code.

## Where

- `ClientExchange.claimedLine`: under `AFTER_HEAD` a failed write takes the place of the claimed words, whoever caused it
- `SandboxForwardProxyHandler.onServerToProxyResponseFailure`, which claims the origin's failure through `RefusalReason.afterHead`
- `ResettingAfterItsAnswerOrigin` and `SandboxProxyWrittenAnswerTest`, which stage a reset before the answer today

## Task

1. A red row first: a chunked answer is under way, a write of it is held, the origin resets the upload.
2. Keep the claimed words when the failure of the write is the one that the upload's failure caused.
3. Leave the words for a client that really left, and for a close of the proxy.

## Done when

The row reads the origin's failure in the line, and the present rows on a client that leaves stay green.
