package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.http.HttpHeaders;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class BrokeredSilenceLineTest {

  private static final Duration AFTER = Duration.ofSeconds(15);

  @Test
  void answerCarriesNoLineUnlessItWasGivenOneAndThenTheVeryLineAndSilence() {
    BrokeredResponse plain = answer(Map.of());
    BrokeredResponse lined = plain.withLineInSilence(AFTER, ": waiting\n");

    assertThat(plain.lineInSilence())
        .isEmpty();
    assertThat(plain.silenceBeforeTheLine())
        .isEmpty();
    assertThat(lined.lineInSilence())
        .contains(": waiting\n");
    assertThat(lined.silenceBeforeTheLine())
        .contains(AFTER);
    assertThat(lined.body())
        .isSameAs(plain.body());
  }

  @ParameterizedTest
  @ValueSource(strings = {"", ": waiting", ": a\rb\n", ": a\r\n", ": a\n\n", ": a\n: b\n", "\n: a"})
  void refusesTextThatIsNotOneWholeLine(String text) {
    assertThatThrownBy(() -> answer(Map.of()).withLineInSilence(AFTER, text))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("the line in a silence takes exactly one line feed, at its end, and no carriage return");
  }

  @ParameterizedTest
  @ValueSource(strings = {": waiting\n", "\n"})
  void takesOneWholeLineAndTheBareLineFeed(String text) {
    assertThat(answer(Map.of()).withLineInSilence(AFTER, text)
        .lineInSilence())
        .contains(text);
  }

  @ParameterizedTest
  @ValueSource(strings = {"PT0S", "PT-1S", "PT0.999S", "PT1H0.001S"})
  void refusesaSilenceOutsideItsRange(Duration after) {
    assertThatThrownBy(() -> answer(Map.of()).withLineInSilence(after, "\n"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("silence " + after + " is ");
  }

  @ParameterizedTest
  @ValueSource(strings = {"gzip", "br", "identity, gzip"})
  void refusesTheLineForaCodedBody(String coding) {
    assertThatThrownBy(() -> answer(Map.of("content-encoding", List.of(coding))).withLineInSilence(AFTER, "\n"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("a line in a silence would break a body with Content-Encoding " + coding);
  }

  @Test
  void takesTheLineForaBodyThatNamesTheIdentityCoding() {
    assertThat(answer(Map.of("Content-Encoding", List.of("Identity"))).withLineInSilence(AFTER, "\n")
        .lineInSilence())
        .isPresent();
  }

  private static BrokeredResponse answer(Map<String, List<String>> fields) {
    return BrokeredResponse.of(200, HttpHeaders.of(fields, (name, value) -> true), new byte[0]);
  }
}
