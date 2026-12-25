---
title: a launch refused inside a diagnostics line never gives its share of the proxy budget back
area: egress
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

On macOS a launch reserves descriptors and threads for its proxy before it opens its diagnostics outbox. A launch that a
diagnostics consumer makes from a line of another launch, while that one is still being built, is refused with
`IllegalStateException` ("warden cannot launch from a diagnostics line of a launch that still holds its claim"). Nothing
closes the reservation on that way out. *Read* in the code.

One budget bounds all sessions of the JVM. Each refusal of this kind takes away the share of one session until the JVM
ends, so after enough of them every launch is refused for lack of budget while nothing runs. A caller meets it only when
his consumer launches from such a line.
[network-egress.md](../docs/network-egress.md) says the reservation is returned "when the launch fails after reserving".

## Where

- `OsSandboxedProcessLauncher.launchOnMacOs`: `ProxyBudgetLedger.reserve`, then `SessionOutbox.launch`
- `SessionOutbox.launch`: the refusal stands before the launch has a scope and before `MacOsSessionTeardown` owns the
  reservation
- `OsSandboxedProcessDeliveryTest.launchFromTheL1SinkIsRefused` reaches the path and does not look at the ledger

## Task

1. Extend the row, or add one beside it, that reads `ProxyBudgetLedger.ofThisLoader().reservedDescriptors()` before and
   after the refused launch. It has to be red first.
2. Refuse before the reservation is made, or close the reservation when the outbox refuses. The first is simpler, because
   the refusal needs nothing of the request.
3. Look at the Linux launcher for the same order. There the reservation is held inside a try, so it is probably fine.

## Done when

The row is green: the refused nested launch leaves the reserved descriptors and threads as they were, and the outer
launch still returns its process.
