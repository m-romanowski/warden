package dev.marcinromanowski.warden.api;

import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.function.Function;

/**
 * A hook's answer to a {@link BrokeredRequest}. warden never writes a hop-by-hop or framing field, and,
 * unless {@link BrokeredUpstream#keepingResponseField} keeps one, never {@code Set-Cookie},
 * {@code Set-Cookie2}, {@code Authentication-Info} or {@code Proxy-Authentication-Info} in any case.
 * A HEAD request and a 204 or 304 status get no body, and their body's subscription is cancelled.
 * Its text names no field value.
 */
public final class BrokeredResponse {

  private static final int LOWEST_STATUS = 200;
  private static final int HIGHEST_STATUS = 599;
  private static final String PSEUDO_FIELD = ":";

  private final int status;
  private final HttpHeaders headers;
  private final Flow.Publisher<List<ByteBuffer>> body;

  private BrokeredResponse(int status, HttpHeaders headers, Flow.Publisher<List<ByteBuffer>> body) {
    if (status < LOWEST_STATUS || status > HIGHEST_STATUS) {
      throw new IllegalArgumentException("status " + status + " is outside 200 to 599, which warden can frame");
    }
    this.status = status;
    this.headers = checked(Preconditions.nonNull(headers, "headers"));
    this.body = Preconditions.nonNull(body, "body");
  }

  /**
   * An answer the hook builds itself.
   *
   * @param status the status, from 200 to 599
   * @param headers the fields, whose HTTP/2 pseudo-fields are dropped
   * @param body the body, pulled one batch at a time as the client takes each
   * @return the answer
   * @throws IllegalArgumentException for a status warden cannot frame, a field name outside the token grammar, or a
   *     value with CR, LF or NUL
   */
  public static BrokeredResponse of(int status, HttpHeaders headers, Flow.Publisher<List<ByteBuffer>> body) {
    return new BrokeredResponse(status, headers, body);
  }

  /**
   * Completes with the JDK client's answer, and cancels {@code sent} when it is cancelled itself, which
   * a future derived with {@code thenApply} does not do. An answer nobody can take any more has its body
   * cancelled, on the thread that completed {@code sent}.
   *
   * @param sent the future {@code HttpClient.sendAsync} returned with {@code BodyHandlers.ofPublisher()}
   * @return the answer for {@link BrokeredRequestHandler#handle}
   */
  public static CompletableFuture<BrokeredResponse> answering(CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent) {
    Preconditions.nonNull(sent, "sent");
    BrokeredAnswer answer = new BrokeredAnswer();
    answer.follow(sent);
    return answer;
  }

  /**
   * Completes with the answer to the request {@code send} sends once {@code ready} gave what it needs, such as a renewed
   * credential. A cancel reaches the sent request, which a cancel of a {@code thenCompose} chain does not. A cancel that
   * comes before the send leaves {@code ready} running, because other requests may share a renewal and a rotated token
   * has to reach its store, and nothing is sent after it. A {@code send} that had passed the last look when the cancel
   * came may still begin, and the future it returns is cancelled. The time {@code ready} takes counts against the answer
   * timeout.
   *
   * @param ready what the request waits for
   * @param send sends the request, on the thread that completes {@code ready}, or on the caller's when it is complete
   * @param <T> what the request needs
   * @return the answer for {@link BrokeredRequestHandler#handle}
   */
  public static <T> CompletableFuture<BrokeredResponse> answeringAfter(
      CompletableFuture<T> ready,
      Function<? super T, CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>>> send
  ) {
    Preconditions.nonNull(ready, "ready");
    Preconditions.nonNull(send, "send");
    BrokeredAnswer answer = new BrokeredAnswer();
    ready.whenComplete((given, failure) -> {
      if (failure != null) {
        answer.completeExceptionally(failure);
        return;
      }
      if (answer.isDone()) {
        return;
      }
      try {
        answer.follow(Preconditions.nonNull(send.apply(given), "sent"));
      } catch (RuntimeException | Error unsent) {
        answer.completeExceptionally(unsent);
      }
    });
    return answer;
  }

  /**
   * The status.
   *
   * @return the status
   */
  public int status() {
    return status;
  }

  /**
   * The fields, without HTTP/2 pseudo-fields.
   *
   * @return the fields
   */
  public HttpHeaders headers() {
    return headers;
  }

  /**
   * The body, pulled one batch at a time as the client takes each.
   *
   * @return the body
   */
  public Flow.Publisher<List<ByteBuffer>> body() {
    return body;
  }

  private static HttpHeaders checked(HttpHeaders headers) {
    Map<String, List<String>> kept = new LinkedHashMap<>();
    headers.map()
        .forEach((name, values) -> {
          if (name.startsWith(PSEUDO_FIELD)) {
            return;
          }
          if (!HttpToken.is(name)) {
            throw new IllegalArgumentException("response field name " + name + " is not a token");
          }
          if (values.stream()
              .anyMatch(BrokeredResponse::breaksTheHead)) {
            throw new IllegalArgumentException("response field " + name + " holds CR, LF or NUL");
          }
          kept.put(name, values);
        });
    return HttpHeaders.of(kept, (name, value) -> true);
  }

  private static boolean breaksTheHead(String value) {
    return value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\0') >= 0;
  }
}
