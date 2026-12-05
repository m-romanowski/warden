package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.NetworkRule;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class NetworkHostMatcherTest {

  @ParameterizedTest
  @ValueSource(strings = {"example.com", "a.b.example.com", "localhost", "192.0.2.7", "xn--80ak6aa92e.com"})
  void theAnyHostPatternMatchesEveryHost(String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern("*"), CanonicalHost.of(candidate)))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"a.example.com", "deep.a.example.com"})
  void theSubdomainPatternMatchesBelowItsSuffix(String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern("*.example.com"), CanonicalHost.of(candidate)))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"example.com", "notexample.com", "example.com.evil.net"})
  void theSubdomainPatternMatchesNeitherApexNorSuffixImpostor(String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern("*.example.com"), CanonicalHost.of(candidate)))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"other.com", "EXAMPLE.COM.evil", "ample.com"})
  void anExactPatternMatchesOnlyItself(String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern("example.com"), CanonicalHost.of(candidate)))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"EXAMPLE.com", "example.COM"})
  void matchingIgnoresCase(String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern("Example.Com"), CanonicalHost.of(candidate)))
        .isTrue();
  }

  @ParameterizedTest
  @CsvSource({
      "denied.example, denied.example.",
      "denied.example, DENIED.EXAMPLE.",
      "93.184.215.14, [::ffff:93.184.215.14]",
      "93.184.215.14, 1572394766",
      "2001:db8::1, [2001:db8::1]",
      "[2001:db8::bad], [2001:db8:0:0:0:0:0:bad]",
      "[2001:db8::bad], 2001:db8::0:bad",
      "2001:db8::bad, [2001:DB8::BAD]",
      "*.example.com, a.EXAMPLE.com.",
      "*.EXAMPLE.com., a.example.com",
      "*.Example.Com, deep.a.example.com",
      "*.127.1, foo.127.1",
      "*.1.2, foo.1.2",
      "*.bücher.example, a.xn--bcher-kva.example",
      "bücher.example, xn--bcher-kva.example",
      "xn--bcher-kva.example, BÜCHER.example"
  })
  void matchesEverySpellingThatNamesTheSameHost(String pattern, String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern(pattern), CanonicalHost.of(candidate)))
        .isTrue();
  }

  @ParameterizedTest
  @CsvSource({
      "93.184.215.14, 93.184.215.15", "2001:db8::bad, 2001:db8::bae", "denied.example, denied.example.evil",
      "*.1.2, 3.1.2", "*.0.2, 192.0.2"
  })
  void matchesNoSpellingOfAnotherHost(String pattern, String candidate) {
    assertThat(NetworkHostMatcher.matches(pattern(pattern), CanonicalHost.of(candidate)))
        .isFalse();
  }

  private static String pattern(String spelling) {
    return NetworkRule.allowHost(spelling, "a pattern under test")
        .hostPattern();
  }
}
