---
title: the answer to a HEAD, and a 304, can say Content-Length 0 where the upstream named no length
area: egress
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

*Read* in the code of warden and of Jetty 12.1.12, not measured. An answer without a body goes out in one last write. Jetty's
`HttpChannelState.lockedPrepareResponse` sets `Content-Length` to the bytes written, which is 0, whenever the last write comes with no
length named, and `HttpGenerator` writes that field for a HEAD and for a 304. It does not look at the method.

- **Forward path:** a HEAD of a download that the origin sends in chunks reads as an empty file. The origin had said nothing.
- **Broker:** `BrokeredFields.respond` drops the hook's `Content-Length`, so every HEAD answer would say 0, also where the hook named
  the real size.

A client that asks for the size first, such as `curl -I` or a downloader, takes the 0 as true. RFC 9110 allows in both answers only
the length that a GET would have got.

## Where

`SandboxForwardProxyHandler.newServerToProxyResponseListener` and `canHaveaBody`, `BrokeredExchange.answer` and `writeTheEnd`,
`ClientStream.send`, through which every head goes. The rows `answerWithoutaBodyNamesNoTransferEncoding` of `ForwardFramingTest` and
`BrokeredFramingTest` see these answers and do not look at the length.

## Task

1. A red row first: HEAD and 304, with and without `Connection: close`, upstream without a length, and a HEAD whose upstream names
   one. Look at the raw head.
2. For a HEAD, `Transfer-Encoding: chunked` in place of an unknown length is allowed by RFC 9112 and makes Jetty write no length
   to an HTTP/1.1 client (by reading). The two rows above assert today that a HEAD has no such field, so that case turns round. For a
   304 take the field out where the upstream sent none, `ClientStream` can do it.
3. Broker: a HEAD answer and a 304 keep the length that the hook named, and the javadoc of `BrokeredResponse` says so.
4. Correct "A HEAD, a 204, a 304 ... name no such field" in [network-egress.md](../docs/network-egress.md) and say
   there that a HEAD of an HTTP/1.0 client, which knows no chunks, still gets the 0.

A 204 has no field today, by reading, and has to stay so.

## Done when

No answer to an HTTP/1.1 client says `Content-Length: 0` that the upstream or the hook did not say, on both paths, held by the rows of
step 1. No 304 says it to any client.
