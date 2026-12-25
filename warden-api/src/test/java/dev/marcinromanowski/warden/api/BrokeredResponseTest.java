package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class BrokeredResponseTest {

  private static final Flow.Publisher<List<ByteBuffer>> NO_BODY = subscriber -> {
  };

  @Test
  void dropsPseudoFieldsAndKeepsEveryOtherField() {
    BrokeredResponse response = new BrokeredResponse(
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
    assertThatThrownBy(() -> new BrokeredResponse(status, headers(Map.of()), NO_BODY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("status " + status + " is outside 200 to 599, which warden can frame");
  }

  @ParameterizedTest
  @ValueSource(ints = {200, 599})
  void acceptsTheEdgesOfTheStatusRange(int status) {
    assertThat(new BrokeredResponse(status, headers(Map.of()), NO_BODY)
        .status())
        .isEqualTo(status);
  }

  @ParameterizedTest
  @ValueSource(strings = {"Set-Cookie\r\nX", "X Y", "X:Y", "X\0Y"})
  void refusesaFieldNameOutsideTheTokenGrammar(String name) {
    assertThatThrownBy(() -> new BrokeredResponse(200, headers(Map.of(name, List.of("v"))), NO_BODY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("response field name " + name + " is not a token");
  }

  @ParameterizedTest
  @ValueSource(strings = {"v\r\nw", "v\rw", "v\nw", "v\0w"})
  void refusesaFieldValueHoldingCrLfOrNul(String value) {
    assertThatThrownBy(() -> new BrokeredResponse(200, headers(Map.of("X-Control", List.of("ok", value))), NO_BODY))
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

  private static HttpHeaders headers(Map<String, List<String>> fields) {
    return HttpHeaders.of(fields, (name, value) -> true);
  }
}
