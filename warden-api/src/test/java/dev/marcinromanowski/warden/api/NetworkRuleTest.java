package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class NetworkRuleTest {

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
          "example.com:443 | port",
          "[2001:db8::1]:443 | port",
          "http://example.com | URL",
          "https://example.com/v1 | URL",
          "example.com/ | path",
          "'denied.example ' | whitespace",
          "' denied.example' | whitespace",
          "a b | whitespace",
          "'denied\texample' | whitespace",
          "den*ied.example | wildcard",
          "*.*.example | wildcard",
          "** | wildcard",
          "*example.com | wildcard",
          "*. | host",
          "*.. | host",
          "*.[::1] | host",
          "[ | host",
          "[] | host",
          "*.[] | host",
          "[127.0.0.1] | host",
          ".example.com | host",
          "example..com | host",
          "*.a..b | host",
          "denied.example.. | host",
          "[2001:db8::bad%1] | host",
          "5867362062 | host",
          "0x15db8d70e | host",
          "93.184.215.014 | host",
          "a!b.example | host",
          "xn--9.example | host",
          "*.xn--a-9.example | host",
          "xn--99999999999.example | host"
      }
  )
  void refusesPatternOutsideTheOneGrammarNamingWhatItIs(String pattern, String what) {
    assertThatThrownBy(() -> NetworkRule.allowHost(pattern, "a pattern outside the grammar"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(pattern)
        .hasMessageContaining(what);
  }

  @ParameterizedTest
  @CsvSource({
      "*, *",
      "*.example.com, *.example.com",
      "*.EXAMPLE.Com., *.example.com",
      "*.Bücher.Example, *.xn--bcher-kva.example",
      "*.127.1, *.127.1",
      "example.com, example.com",
      "Example.Com., example.com",
      "bücher.example, xn--bcher-kva.example",
      "xn--bcher-kva.example, xn--bcher-kva.example",
      "under_score.example, under_score.example",
      "93.184.215.14, 93.184.215.14",
      "1572394766, 93.184.215.14",
      "2001:db8::bad, 2001:db8:0:0:0:0:0:bad",
      "[2001:db8::bad], 2001:db8:0:0:0:0:0:bad",
      "faß.example, xn--fa-hia.example",
      "*.İstanbul.example, *.xn--istanbul-o0e.example",
      "*.１.２, *.1.2",
      "*.Bücher.Example。, *.xn--bcher-kva.example"
  })
  void keepsEveryPatternOfTheGrammarInTheSpellingRequestsAreReadInto(String pattern, String canonical) {
    assertThat(NetworkRule.allowHost(pattern, "a pattern of the grammar")
        .hostPattern())
        .isEqualTo(canonical);
  }

  @ParameterizedTest
  @ValueSource(strings = {"x.invalid", "*.a.invalid", "*.invalid", "invalid", "X.INVALID.", "ｘ.ｉｎｖａｌｉｄ", "*.ＩＮＶＡＬＩＤ"})
  void refusesEveryPatternUnderTheReservedInvalidNameWhichTheProxyDecidesBeforeAnyRule(String pattern) {
    assertThatThrownBy(() -> NetworkRule.allowHost(pattern, "a reserved name"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("hostPattern " + pattern + " is outside the rule grammar: it is under the reserved .invalid name, which the proxy"
            + " decides before any rule");
  }

  @ParameterizedTest
  @ValueSource(strings = {"*", "*.example", "invalid.example", "*.invalid.example", "xinvalid"})
  void keepsEveryPatternBesideTheReservedInvalidName(String pattern) {
    assertThat(NetworkRule.allowHost(pattern, "a pattern beside the reserved name")
        .hostPattern())
        .isEqualTo(pattern);
  }
}
