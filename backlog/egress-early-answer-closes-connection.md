---
title: an answer that comes before the proxy saw the upload sent closes the connection, and can be cut
area: egress
kind: gap
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

An origin may answer before Jetty's client has reported the end of the upload. On the forward path of plain http warden then does
more than it has to:

- **The head says `Connection: close`,** although the client's request was read whole. The client opens a new connection, and
  requests it had pipelined behind get no answer and no line.
- **An answer that arrived whole can be cut.** When the upload fails afterwards, the failure is passed on to the client's request,
  and Jetty's server fails the last pending write with it.

*Read* in the code. No request is judged wrongly by this, the present code is the stricter side. An answer lost before warden
wrote a byte is the task `egress-answer-is-lost-when-only-the-upload-failed`.

## Where

`ClientExchange.requestEnded`, `UntypedRequestContent.sent`, `ClientStream`, and `onServerToProxyResponseFailure` and `onComplete` of
the response listener in `SandboxForwardProxyHandler`. The page is [network-egress.md](../docs/network-egress.md), "The price is reuse".

**A form that worked on an older tree,** before the broker and the chunked framing in `onHeaders`:

- *count an upload as ended once its last chunk is read*: `UntypedRequestContent.read` notes the last chunk. `ended()` is that and no
  failure. It replaces the success notice in `requestEnded`.
- *leave the client's request unfailed when its upload fails after the last chunk was read*: `fail` records the failure and does not
  call `body.fail` then.
- *end an exchange on its answer's own last write* and *take the success path on every answer Jetty's client received whole*: in
  `onComplete`, when the response has no failure, wait with `whenComplete` for the last write and end by its result.
- *end a whole Content-Length answer normally once its writes finish*: `ClientExchange` counts the write callbacks that have not
  returned and decides once, after the last. Only an answer whose every `Content-Length` byte was written ends normally.
- *keep the wrapped stream's failure first when the answer hook throws too*: `ClientStream` adds the second failure as suppressed.

## Task

1. Take all of it as one piece. The first change alone keeps connections whose failures only the later ones handle.
2. The case for brokered uploads in `requestEnded` stays as it is. Add a row with a brokered exchange beside a waiting one.
3. Rows: hold the write of the upload's last chunk, let the answer come first, and send a second request on the connection. Fail
   the upload before, during and after the last write of a whole answer, with a length and in chunks. If the branch
   `fix/proxy-egress-items` is there, it holds the code above and these rows.
4. Correct the page, and have the code reviewed, because it decides when a connection lives.

## Done when

Rows show a kept connection for a request read whole, and a whole answer for an upload that fails while the last write is pending. A
request pipelined behind a cut answer is still never judged, and the whole proxy suite is green on both systems.

## Rejected

Counting the upload as ended by Jetty's notices of the commit or the content. Their order against the answer is not fixed.
