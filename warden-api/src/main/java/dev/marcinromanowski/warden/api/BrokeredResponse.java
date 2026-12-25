package dev.marcinromanowski.warden.api;

import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.function.Function;

/**
 * A hook's answer to a {@link BrokeredRequest}. warden never writes a hop-by-hop or framing field, and,
 * unless {@link BrokeredUpstream#keepingResponseField} keeps one, never {@code Set-Cookie},
 * {@code Set-Cookie2}, {@code Authentication-Info} or {@code Proxy-Authentication-Info} in any case.
 * A HEAD request and a 204 or 304 status get no body, and their body's subscription is cancelled.
 * Its text names no field value. warden subscribes to the body exactly once for each call whose future completed with
 * this answer, also when nobody takes it any more, unless the JVM can start no thread for that. The first of completion,
 * error and cancel ends the subscription. A cancel can still follow and means nothing then, so release what it holds once.
 */
public final class BrokeredResponse {

  /** The shortest silence after which a line can be written. */
  public static final Duration MINIMUM_SILENCE = Duration.ofSeconds(1);

  private static final int LOWEST_STATUS = 200;
  private static final int HIGHEST_STATUS = 599;
  private static final String PSEUDO_FIELD = ":";

  private final int status;
  private final HttpHeaders headers;
  private final Flow.Publisher<List<ByteBuffer>> body;
  private final Optional<SilenceLine> silence;

  private BrokeredResponse(int status, HttpHeaders headers, Flow.Publisher<List<ByteBuffer>> body, Optional<SilenceLine> silence) {
    if (status < LOWEST_STATUS || status > HIGHEST_STATUS) {
      throw new IllegalArgumentException("status " + status + " is outside 200 to 599, which warden can frame");
    }
    this.status = status;
    this.headers = checked(Preconditions.nonNull(headers, "headers"));
    this.body = Preconditions.nonNull(body, "body");
    this.silence = silence;
    silence.ifPresent(line -> line.refuseaCodedBody(this.headers));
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
    return new BrokeredResponse(status, headers, body, Optional.empty());
  }

  /**
   * An answer in the hook's own words. The fields describe this body, so do not take {@code Content-Encoding},
   * {@code Content-Type}, {@code ETag} or a digest over from another answer.
   *
   * @param status the status, from 200 to 599
   * @param headers the fields, whose HTTP/2 pseudo-fields are dropped
   * @param body the whole body, copied
   * @return the answer
   * @throws IllegalArgumentException as {@link #of(int, HttpHeaders, Flow.Publisher)} does
   */
  public static BrokeredResponse of(int status, HttpHeaders headers, byte[] body) {
    return new BrokeredResponse(status, headers, new BytesBody(Preconditions.nonNull(body, "body")), Optional.empty());
  }

  /**
   * An answer whose body {@code writer} writes. The head goes out at once, so the status and the fields are final before the writer
   * runs, and what goes wrong later can only be told in the body. Each subscription to {@link #body()} runs the writer once, from the
   * first request on, and a cancel waits for its return.
   *
   * @param status the status, from 200 to 599
   * @param headers the fields, whose HTTP/2 pseudo-fields are dropped
   * @param writer writes the body
   * @return the answer
   * @throws IllegalArgumentException as {@link #of(int, HttpHeaders, Flow.Publisher)} does
   */
  public static BrokeredResponse writing(int status, HttpHeaders headers, BrokeredWriter writer) {
    return new BrokeredResponse(status, headers, new WrittenBody(Preconditions.nonNull(writer, "writer")), Optional.empty());
  }

  /**
   * This answer with one whole line that warden writes between two whole lines of the body whenever the hook gave nothing for
   * {@code after}. It is never written inside a line, so the body is text in lines, uncoded, and a body that stays in the middle of a
   * line gets none. A line does not count as the hook's, so the body gap timeout still ends a hook that is stuck, and a silence as long
   * as that timeout never gives a line. An event stream takes {@code ": waiting\n"}, which its readers ignore. There a bare
   * {@code "\n"} would end a half event, while it is a harmless filler between lines of JSON. Do not forward the payload's
   * {@code Accept-Encoding}, or the upstream's bytes come coded.
   *
   * @param after from {@link #MINIMUM_SILENCE} to {@link BrokeredUpstream#MAXIMUM_BODY_GAP_TIMEOUT}
   * @param line the line, with exactly one line feed at its end and no carriage return
   * @return the answer with that line
   * @throws IllegalArgumentException for another silence or line, or when the fields name a {@code Content-Encoding}
   */
  public BrokeredResponse withLineInSilence(Duration after, String line) {
    return new BrokeredResponse(status, headers, body, Optional.of(new SilenceLine(after, line)));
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
   * The line warden writes in a silence of the hook, empty without one.
   *
   * @return the line
   */
  public Optional<String> lineInSilence() {
    return silence.map(SilenceLine::line);
  }

  /**
   * The silence after which that line is written, empty without one.
   *
   * @return the silence
   */
  public Optional<Duration> silenceBeforeTheLine() {
    return silence.map(SilenceLine::after);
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
