package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class BrokeredUpstreamTest {

  private static final BrokeredRequestHandler UNANSWERED = request -> new CompletableFuture<>();
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
          "api.example.com | sentinel host api.example.com is not under .invalid, so it could name a real host",
          "invalid.example | sentinel host invalid.example is not under .invalid, so it could name a real host",
          "xinvalid | sentinel host xinvalid is not under .invalid, so it could name a real host",
          "192.0.2.7 | sentinel host 192.0.2.7 is not under .invalid, so it could name a real host",
          "invalid | sentinel host invalid is the reserved name itself, not a name under it",
          "INVALID. | sentinel host INVALID. is the reserved name itself, not a name under it",
          "m.invalid:80 | sentinel host m.invalid:80 names a port, and a sentinel is reached on port 80 only",
          "m.invalid:8080 | sentinel host m.invalid:8080 names a port, and a sentinel is reached on port 80 only",
          "*.m.invalid | sentinel host *.m.invalid is a pattern, and a sentinel names one host",
          "m..invalid | sentinel host m..invalid names no host warden can read: it has an empty label, which no resolver reads as a host"
      }
  )
  void refusesaSentinelThatIsNotOneNameUnderInvalid(String host, String message) {
    assertThatThrownBy(() -> BrokeredUpstream.sentinel(host, UNANSWERED, RESPONSES))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(message);
  }

  @ParameterizedTest
  @CsvSource({"S.Broker.INVALID., s.broker.invalid", "model.broker.invalid, model.broker.invalid", "ｍ.ｉｎｖａｌｉｄ, m.invalid"})
  void readsTheSentinelIntoItsCanonicalSpelling(String spelling, String host) {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(spelling, UNANSWERED, RESPONSES);

    assertThat(upstream.host())
        .isEqualTo(host);
    assertThat(upstream.baseUri())
        .isEqualTo(URI.create("http://" + host));
  }

  @Test
  void refusesaRouteListedTwice() {
    assertThatThrownBy(() -> BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES,
        BrokeredRoute.exact("POST", "/v1/responses")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("brokered upstream model.broker.invalid lists route POST /v1/responses twice");
  }

  @Test
  void keepsTheRoutesInTheOrderTheyWereDeclaredAndCopiesOnEveryChange() {
    BrokeredUpstream first = BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES);
    BrokeredUpstream second = first.allowing(BrokeredRoute.prefix("GET", "/v1/models/"));

    assertThat(first.routes())
        .containsExactly(RESPONSES);
    assertThat(second.routes())
        .containsExactly(RESPONSES, BrokeredRoute.prefix("GET", "/v1/models/"));
    assertThat(second.handler())
        .isSameAs(UNANSWERED);
  }

  @Test
  void startsWithTheDefaultTunables() {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES);

    assertThat(List.of(upstream.answerTimeout(), upstream.bodyGapTimeout()))
        .containsExactly(Duration.ofMinutes(5), Duration.ofMinutes(5));
    assertThat(upstream.requestBodyLimit())
        .isEqualTo(32L * 1024 * 1024);
    assertThat(upstream.liveCallLimit())
        .isEqualTo(32);
    assertThat(upstream.keptResponseFields())
        .isEmpty();
  }

  @Test
  void acceptsEveryTunableAtBothEdgesOfItsRange() {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES);

    assertThat(List.of(
        upstream.withAnswerTimeout(Duration.ofSeconds(1))
            .answerTimeout(),
        upstream.withAnswerTimeout(Duration.ofHours(1))
            .answerTimeout(),
        upstream.withBodyGapTimeout(Duration.ofSeconds(1))
            .bodyGapTimeout(),
        upstream.withBodyGapTimeout(Duration.ofHours(1))
            .bodyGapTimeout()
    ))
        .containsExactly(Duration.ofSeconds(1), Duration.ofHours(1), Duration.ofSeconds(1), Duration.ofHours(1));
    assertThat(List.of(
        upstream.withRequestBodyLimit(0)
            .requestBodyLimit(),
        upstream.withRequestBodyLimit(1L << 30)
            .requestBodyLimit()
    ))
        .containsExactly(0L, 1L << 30);
    assertThat(List.of(
        upstream.withLiveCallLimit(1)
            .liveCallLimit(),
        upstream.withLiveCallLimit(1024)
            .liveCallLimit()
    ))
        .containsExactly(1, 1024);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "answerTimeout PT0.999S is below PT1S", "answerTimeout PT1H0.001S is above PT1H",
      "bodyGapTimeout PT0.999S is below PT1S", "bodyGapTimeout PT1H0.001S is above PT1H",
      "requestBodyLimit -1 is below 0", "requestBodyLimit 1073741825 is above 1073741824",
      "liveCallLimit 0 is below 1", "liveCallLimit 1025 is above 1024"
  })
  void refusesEveryTunableOneUnitOutsideItsRange(String message) {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES);
    Function<BrokeredUpstream, BrokeredUpstream> change = switch (message.substring(0, message.indexOf(' ')) + message.contains("below")) {
      case "answerTimeouttrue" -> given -> given.withAnswerTimeout(Duration.ofMillis(999));
      case "answerTimeoutfalse" -> given -> given.withAnswerTimeout(Duration.ofHours(1)
          .plusMillis(1));
      case "bodyGapTimeouttrue" -> given -> given.withBodyGapTimeout(Duration.ofMillis(999));
      case "bodyGapTimeoutfalse" -> given -> given.withBodyGapTimeout(Duration.ofHours(1)
          .plusMillis(1));
      case "requestBodyLimittrue" -> given -> given.withRequestBodyLimit(-1);
      case "requestBodyLimitfalse" -> given -> given.withRequestBodyLimit((1L << 30) + 1);
      case "liveCallLimittrue" -> given -> given.withLiveCallLimit(0);
      default -> given -> given.withLiveCallLimit(1025);
    };

    assertThatThrownBy(() -> change.apply(upstream))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(message);
  }

  @ParameterizedTest
  @CsvSource({"Set-Cookie, set-cookie", "set-cookie2, set-cookie2", "AUTHENTICATION-INFO, authentication-info",
      "Proxy-Authentication-Info, proxy-authentication-info"})
  void keepsEachOfTheFourStrippedResponseFieldsNamedInAnyCase(String name, String kept) {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES)
        .keepingResponseField(name);

    assertThat(upstream.keptResponseFields())
        .containsExactly(kept);
  }

  @ParameterizedTest
  @ValueSource(strings = {"x-trace", "Authorization", "Set-Cookie3", "Cookie"})
  void refusesToKeepaFieldWardenDoesNotStrip(String name) {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel("model.broker.invalid", UNANSWERED, RESPONSES);

    assertThatThrownBy(() -> upstream.keepingResponseField(name))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("response field " + name + " is not one warden strips, so there is nothing to keep");
  }
}
