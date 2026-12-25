---
title: a brokered call runs on until the answer timeout when its client has gone
area: broker
kind: limit
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A payload sends a request to a brokered upstream and closes the connection before the hook has answered. warden notices it
only when it writes the head or when the answer timeout ends. Until then the hook works on, its request to the provider
runs and may cost money, and it counts against the live calls of that upstream, so other requests can get 503. A payload
that is stopped by its user does exactly this. *Measured* by
`BrokeredTimingTest.endsaSilentHookWithinTheAnswerTimeoutOnceItsClientLeft`.

Once the head is written a client that leaves is noticed at the next write, and a line in silence shortens that.

The same holds for the plain proxy while it waits for an origin,
[network-egress.md](../docs/network-egress.md) states it there: Jetty demands nothing more of a request it is handling.

## Where

`BrokeredExchange` with its failure listener, `BrokeredUpload`, `Utf8HostEndPoint`, `BrokeredLiveCalls`.

## Task

1. Find out whether the connection can be watched for its end while the answer is awaited. An end point that asks for a
   fill sees the end of the stream, but also a second request sent ahead, which has to be kept.
2. A half close is not a leave. A client may close its sending side and still read the answer, and
   `passesaClientsHalfCloseOnAndKeepsItsAnswerComingAfterwards` holds that on Linux. So only a reset is certain, or a write
   that fails. On Linux the client sits behind the socat of the bridge: find out first what the proxy sees there of a reset.
3. When the leave is certain, cancel the hook's future as the answer timeout does. A renewal of the credential runs on, see
   [decisions.md](../docs/decisions.md#a-cancel-leaves-a-credentials-renewal-running).

## Done when

A row with a client that resets before the head sees the hook cancelled and the live call given back long before the answer
timeout, and the half-close row stays green. If a reset cannot be seen without a read,
[network-egress.md](../docs/network-egress.md) says so for the broker too.
