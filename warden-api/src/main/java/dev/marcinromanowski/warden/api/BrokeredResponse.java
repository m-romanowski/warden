package dev.marcinromanowski.warden.api;

import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;

/**
 * A hook's answer to a {@link BrokeredRequest}. warden never writes a hop-by-hop or framing field, and,
 * unless {@link BrokeredUpstream#keepingResponseField} keeps one, never {@code Set-Cookie},
 * {@code Set-Cookie2}, {@code Authentication-Info} or {@code Proxy-Authentication-Info} in any case.
 * A HEAD request and a 204 or 304 status get no body, and their body's subscription is cancelled.
 *
 * @param status the status, from 200 to 599
 * @param headers the fields, without HTTP/2 pseudo-fields, which the constructor drops
 * @param body the body, pulled one batch at a time as the client takes each
 */
public record BrokeredResponse(int status, HttpHeaders headers, Flow.Publisher<List<ByteBuffer>> body) {

  private static final int LOWEST_STATUS = 200;
  private static final int HIGHEST_STATUS = 599;
  private static final String PSEUDO_FIELD = ":";

  /** Refuses a status warden cannot frame, a field name outside the token grammar, and a value with CR, LF or NUL. */
  public BrokeredResponse {
    if (status < LOWEST_STATUS || status > HIGHEST_STATUS) {
      throw new IllegalArgumentException("status " + status + " is outside 200 to 599, which warden can frame");
    }
    headers = checked(Preconditions.nonNull(headers, "headers"));
    Preconditions.nonNull(body, "body");
  }

  /**
   * Completes with the JDK client's answer, and cancels {@code sent} when it is cancelled itself, which
   * a future derived with {@code thenApply} does not do.
   *
   * @param sent the future {@code HttpClient.sendAsync} returned with {@code BodyHandlers.ofPublisher()}
   * @return the answer for {@link BrokeredRequestHandler#handle}
   */
  public static CompletableFuture<BrokeredResponse> answering(CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent) {
    Preconditions.nonNull(sent, "sent");
    BrokeredAnswer answer = new BrokeredAnswer(sent);
    sent.whenComplete((response, failure) -> {
      if (failure != null) {
        answer.completeExceptionally(failure);
        return;
      }
      try {
        answer.complete(new BrokeredResponse(response.statusCode(), response.headers(), response.body()));
      } catch (RuntimeException unusable) {
        answer.completeExceptionally(unusable);
      }
    });
    return answer;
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
