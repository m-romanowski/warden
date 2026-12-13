package dev.marcinromanowski.warden.api;

import java.util.concurrent.CompletableFuture;

/**
 * Resolves an unmatched network-egress request live, e.g. by asking an operator. Once-only: the
 * returned future answers exactly this one connection attempt. warden never caches a decision
 * across requests, a caller wanting that wraps this interface itself.
 */
@FunctionalInterface
public interface NetworkAskHandler {

  /**
   * Asks for a decision on the given request. warden calls this on a thread of its own and
   * interrupts that thread when the decision ends, by the returned answer, by the ask timeout or by
   * the proxy's close, and cancels the returned future then, on a thread of its own, so a handler
   * that blocks should answer an interrupt and a slow cancel delays no close.
   */
  CompletableFuture<Decision> ask(NetworkAskRequest request);

}
