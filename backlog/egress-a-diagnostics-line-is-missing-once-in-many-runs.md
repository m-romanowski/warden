---
title: once in many runs the proxy writes no line for a request it refused or ended
area: egress
kind: question
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

`network-egress.md` says that every exchange the proxy saw writes one terminal line unless it was answered whole. Three
rows, one of them in two cases, have shown a missing line on Ubuntu 26.04, December 2026, and nobody found the cause. No
request was forwarded that should not be, as far as the rows show. What is lost is the line a user reads to learn why
something failed.

| row | how often | what was missing |
| --- | --- | --- |
| `SandboxProxyServerTest.namesNoTargetForaTunnelTargetJettyCannotReadWhereTheRawLayerKeptNoHead` | 3 of 20, then 1 of 20 | `HTTP <no target> refused=400 Bad Authority` |
| `SandboxProxyServerTest.namesTheRefusedRequestOrNoTargetButNeverAnotherOnTheSameConnection`, case "a field too long after a body the raw layer cannot count" | once in a full parallel run, 63 full runs before it green, 0 of 60 alone | `HTTP GET <no target> refused=431 Request Header Fields Too Large` |
| the same row, case "a tunnel port Jetty cannot read after a body the raw layer cannot count" | once in a full parallel run on a busy machine | `HTTP <no target> refused=400 Bad port` |
| `SandboxProxyWrittenAnswerTest.namesOnlyWhatItWroteToTheClientWhenItClosesDuringAnExchange`, `ORIGIN_ANSWERS_FORWARD` | once under load, then 0 of 20 alone | the line for an exchange that the proxy's close ended, 15 ms after the request reached the origin, which is when the origin answers |

The first line of the table and the last were seen before the proxy learned to read no request behind an answer that ends the connection
(`Utf8HostEndPoint`). In the first three lines of the table the refused request stands behind another one on the same connection. If the first
answer now ends that connection, the second is not read at all, and then the row and not the proxy is wrong. The 431 row
reads the lines after the proxy closed, so waiting longer does not help it, and it does not check the answer.

## Where

- `Utf8HostEndPoint`, `Utf8HostRequestStream`, `ExchangeLines`, `ClientWrites`, `SandboxProxyServer.stopServing`
- `ClientExchange.settle`, which writes no line while a write of the answer is under way, also after the exchange ended. One
  way to lose a line there is known, see `egress-request-line-lost-when-the-stop-fails`
- The first row prints its statuses, its lines and what the raw layer kept when nothing came. The cases of the second come
  from `headsJettyRefusesBesideAnother`. A neighbour is `HeadAfterUncountedBodyTest`

## Task

1. Loop the rows on Linux on the present code, each 100 times alone and beside the other unit tests on a machine with few
   cores. Let each print the answer the client read and every line of the proxy.
2. For all but the last: if the client read the refusal, the line is lost in the proxy, so follow `ClientExchange` from the claim
   to the write. If it read none, find whether the second request was read. If not, let the row stage the state it names, by
   an answer that keeps the connection, or accept that nothing was read.
3. For the last, find whether the line came after `close()` returned or never. A line after the return breaks what the page
   says about the close.
4. Fix the cause and write a row that stages the order without a sleep.

## Done when

The order that loses a line is staged in a row that is red without the fix, or the page says when no line is written and the
rows say what they may assert and why. All three are green 100 times under load. If no line gets lost in the runs of step 1,
network-egress.md says in its list of claims what was run and that the cause is unknown.
