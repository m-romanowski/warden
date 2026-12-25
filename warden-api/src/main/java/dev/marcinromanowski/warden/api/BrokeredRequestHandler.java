package dev.marcinromanowski.warden.api;

import java.util.concurrent.CompletableFuture;

/**
 * The hook outside the sandbox that answers a {@link BrokeredUpstream}'s requests, typically by adding
 * a credential and sending the request on. Set your own credential with {@code setHeader}, never {@code header}, so the
 * placeholder does not travel beside it, and forward an allowlist of the fields your upstream needs rather than every field,
 * because a method, path or scope override such as {@code X-HTTP-Method-Override} or {@code X-Original-URL} would carry the
 * credential past the route. warden writes no credential, and everything you return reaches the payload, except the fields
 * {@link BrokeredResponse} strips. Never broker a route whose answer carries a credential or something derived from one: a
 * token endpoint, an upstream that echoes request headers, a signed URL in a redirect or a body, or an error body that
 * quotes part of the key, as a 401 can.
 */
@FunctionalInterface
public interface BrokeredRequestHandler {

  /**
   * Answers one request. warden calls this and every other method of the hook's code, the returned future, the response body's
   * publisher, subscription and batches, and the request body's subscriber, on virtual threads warden owns: the exchange's own thread
   * and its upload thread, and short-lived threads for the discard of a late answer, a cancel whose subscription arrives on a thread
   * warden does not own, a second body subscriber's refusal and an upload subscribed after the exchange ended, each counted against the
   * live call limit while it runs. A cancel may also run on another exchange's thread. A throw, a null, an exceptional completion or an
   * unusable response is answered 502, or cut after the head, and the throwable reaches no line, no response and no output stream. A
   * hook that renews a credential before it sends returns {@link BrokeredResponse#answeringAfter}, so a cancel reaches what it sent.
   * A hook that still blocks when its exchange ends otherwise than by its own answer is interrupted.
   *
   * @param request the request, whose headers still carry the payload's placeholder credential
   * @return the response, see {@link BrokeredResponse#answering} and {@link BrokeredResponse#answeringAfter}
   */
  CompletableFuture<BrokeredResponse> handle(BrokeredRequest request);

}
