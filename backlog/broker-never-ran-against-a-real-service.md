---
title: no real service with a real login has stood behind a brokered upstream
area: broker
kind: test
target: 5.1
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Every row of the broker and the sample `warden-example-broker` use a local server and an invented credential. *Read*. So nobody has
seen how a hook does with what a provider adds: a token that is renewed while an answer streams, a login that ends, limits on
requests, compressed and very long streams, HTTP/2 between the hook and the provider, and an official client that does not let
its address be set to plain http. [limits.md](../docs/limits.md#who-can-reach-a-brokered-upstream) says so.

## Where

`BrokeredUpstream`, `BrokeredResponse`, `BrokeredExchange`, `BrokeringHook` of `examples/warden-example-broker`, "A brokered upstream" in
[network-egress.md](../docs/network-egress.md#a-brokered-upstream), `BrokeredLaunchEnforcementTest`.

## Task

1. **The maintainer decides** which service and which account of his is used. The credential stays outside the sandbox, outside the
   repository and out of every log.
2. Run an ordinary client of that service in a session with a hook in front of it, on macOS and on Linux: a short answer, a stream
   of some minutes, a client that leaves in the middle, a renewal during a stream, a refused login.
3. Look for the credential in everything the payload can read: its answers, headers, environment, files and the diagnostics lines.
4. Turn each difference from the stand-ins into a row with a stand-in that behaves in the same way.

## Done when

The page says which service was tried, with what and when, and the sentence in `limits.md` goes. What was found is corrected or has a
task of its own.
