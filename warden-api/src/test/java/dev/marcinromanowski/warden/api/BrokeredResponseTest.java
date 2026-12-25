package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredResponseTest {

  private static final String TOKEN = "FAKE-DECOY-NOT-REAL-token";
  private static final Flow.Publisher<List<ByteBuffer>> NO_BODY = subscriber -> {
  };

  @Test
  void dropsPseudoFieldsAndKeepsEveryOtherField() {
    BrokeredResponse response = BrokeredResponse.of(
        200, headers(Map.of(":status", List.of("200"), "content-type", List.of("text/event-stream"))), NO_BODY
    );

    assertThat(response.headers()
        .map())
        .containsOnlyKeys("content-type")
        .containsEntry("content-type", List.of("text/event-stream"));
  }

  @ParameterizedTest
  @ValueSource(ints = {101, 199, 600, 0, -1})
  void refusesaStatusWardenCannotFrame(int status) {
    assertThatThrownBy(() -> BrokeredResponse.of(status, headers(Map.of()), NO_BODY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("status " + status + " is outside 200 to 599, which warden can frame");
  }

  @ParameterizedTest
  @ValueSource(ints = {200, 599})
  void acceptsTheEdgesOfTheStatusRange(int status) {
    assertThat(BrokeredResponse.of(status, headers(Map.of()), NO_BODY)
        .status())
        .isEqualTo(status);
  }

  @ParameterizedTest
  @ValueSource(strings = {"Set-Cookie\r\nX", "X Y", "X:Y", "X\0Y"})
  void refusesaFieldNameOutsideTheTokenGrammar(String name) {
    assertThatThrownBy(() -> BrokeredResponse.of(200, headers(Map.of(name, List.of("v"))), NO_BODY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("response field name " + name + " is not a token");
  }

  @ParameterizedTest
  @ValueSource(strings = {"v\r\nw", "v\rw", "v\nw", "v\0w"})
  void refusesaFieldValueHoldingCrLfOrNul(String value) {
    assertThatThrownBy(() -> BrokeredResponse.of(200, headers(Map.of("X-Control", List.of("ok", value))), NO_BODY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("response field X-Control holds CR, LF or NUL");
  }

  @Test
  void answeringCompletesWithTheSentResponseAndCancelsTheSentFutureWhenCancelled() {
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>();

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answering(sent);
    answer.cancel(true);

    assertThat(sent)
        .isCancelled();
  }

  @Test
  void discardsTheBodyOfAnAnswerThatArrivesWhileTheCancelIsOnItsWayToTheSentFuture() {
    CancelCountingBody body = new CancelCountingBody();
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>() {
      @Override
      public boolean cancel(boolean mayInterruptIfRunning) {
        complete(answered(200, body));
        return false;
      }
    };

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answering(sent);
    answer.cancel(true);

    assertThat(answer)
        .isCancelled();
    assertThat(body.cancels())
        .isOne();
  }

  @Test
  void discardsTheBodyOfAnAnswerWardenCannotFrame() {
    CancelCountingBody body = new CancelCountingBody();

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answering(CompletableFuture.completedFuture(answered(101, body)));

    assertThat(answer)
        .isCompletedExceptionally();
    assertThat(body.cancels())
        .isOne();
  }

  @Test
  void leavesTheBodyOfAnAnswerItHandsOnToWhoeverTakesIt() {
    CancelCountingBody body = new CancelCountingBody();

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answering(CompletableFuture.completedFuture(answered(200, body)));

    assertThat(answer.join()
        .body())
        .isSameAs(body);
    assertThat(body.cancels())
        .isZero();
  }

  @Test
  void sendsWithWhatTheRequestWaitedForAndCompletesWithItsAnswer() {
    CompletableFuture<String> renewal = new CompletableFuture<>();
    List<String> sentWith = new ArrayList<>();
    CancelCountingBody body = new CancelCountingBody();

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answeringAfter(renewal, token -> {
      sentWith.add(token);
      return CompletableFuture.completedFuture(answered(202, body));
    });
    List<String> sentBeforeTheRenewal = List.copyOf(sentWith);
    renewal.complete(TOKEN);

    assertThat(answer.join()
        .status())
        .isEqualTo(202);
    assertThat(sentBeforeTheRenewal)
        .isEmpty();
    assertThat(sentWith)
        .containsExactly(TOKEN);
  }

  @Test
  void cancelReachesTheRequestSentAfterTheRenewal() {
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>();

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answeringAfter(CompletableFuture.completedFuture(TOKEN), token -> sent);
    answer.cancel(true);

    assertThat(sent)
        .isCancelled();
  }

  @Test
  void cancelReachesTheRequestWhoseSendWasRunningWhenItCame() {
    CompletableFuture<String> renewal = new CompletableFuture<>();
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>();
    AtomicReference<CompletableFuture<BrokeredResponse>> cancelled = new AtomicReference<>();

    cancelled.set(BrokeredResponse.answeringAfter(renewal, token -> {
      CompletableFuture<BrokeredResponse> answer = cancelled.get();
      answer.cancel(true);
      return sent;
    }));
    renewal.complete(TOKEN);

    assertThat(sent)
        .isCancelled();
  }

  @Test
  void requestWhoseAnswerEndedOtherwiseWhileItsSendRanIsCancelled() {
    CompletableFuture<String> renewal = new CompletableFuture<>();
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>();
    AtomicReference<CompletableFuture<BrokeredResponse>> ended = new AtomicReference<>();

    ended.set(BrokeredResponse.answeringAfter(renewal, token -> {
      CompletableFuture<BrokeredResponse> answer = ended.get();
      answer.completeExceptionally(new TimeoutException());
      return sent;
    }));
    renewal.complete(TOKEN);

    assertThat(sent)
        .isCancelled();
  }

  @Test
  void cancelBeforeTheSendLeavesTheRenewalRunningAndSendsNothingAfterIt() {
    CompletableFuture<String> renewal = new CompletableFuture<>();
    AtomicInteger sends = new AtomicInteger();

    CompletableFuture<BrokeredResponse> answer = BrokeredResponse.answeringAfter(renewal, token -> {
      sends.incrementAndGet();
      return new CompletableFuture<>();
    });
    answer.cancel(true);
    boolean renewalRanOn = !renewal.isDone();
    renewal.complete(TOKEN);

    assertThat(renewalRanOn)
        .isTrue();
    assertThat(sends)
        .hasValue(0);
  }

  @Test
  void failsWithTheRenewalsFailureAndWithTheSendsOwn() {
    IllegalStateException refused = new IllegalStateException("renewal refused");
    IllegalStateException unsent = new IllegalStateException("not sent");

    CompletableFuture<BrokeredResponse> unrenewed =
        BrokeredResponse.answeringAfter(CompletableFuture.failedFuture(refused), token -> new CompletableFuture<>());
    CompletableFuture<BrokeredResponse> thrown = BrokeredResponse.answeringAfter(CompletableFuture.completedFuture(TOKEN), token -> {
      throw unsent;
    });

    assertThat(List.of(unrenewed.exceptionNow(), thrown.exceptionNow()))
        .containsExactly(refused, unsent);
  }

  @Test
  void textOfRequestAndOfAnswerHoldsNoFieldValue() {
    HttpHeaders fields = headers(Map.of("Authorization", List.of(TOKEN)));
    BrokeredRequest request = BrokeredRequest.of("POST", "/v1/responses", Optional.of("key=" + TOKEN), fields, OptionalLong.empty(),
        subscriber -> {
        });

    assertThat(request.toString() + BrokeredResponse.of(200, fields, NO_BODY))
        .doesNotContain(TOKEN);
  }

  private static HttpResponse<Flow.Publisher<List<ByteBuffer>>> answered(int status, Flow.Publisher<List<ByteBuffer>> body) {
    return new AnsweredHttpResponse(status, headers(Map.of()), body);
  }

  private static HttpHeaders headers(Map<String, List<String>> fields) {
    return HttpHeaders.of(fields, (name, value) -> true);
  }
}
