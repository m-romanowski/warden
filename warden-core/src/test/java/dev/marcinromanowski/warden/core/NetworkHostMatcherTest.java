package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class NetworkHostMatcherTest {

  @ParameterizedTest
  @ValueSource(strings = {"example.com", "a.b.example.com", "localhost", "192.0.2.7", "xn--80ak6aa92e.com"})
  void theAnyHostPatternMatchesEveryHost(String candidate) {
    assertThat(NetworkHostMatcher.matches("*", candidate))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"a.example.com", "deep.a.example.com"})
  void theSubdomainPatternMatchesBelowItsSuffix(String candidate) {
    assertThat(NetworkHostMatcher.matches("*.example.com", candidate))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"example.com", "notexample.com", "example.com.evil.net"})
  void theSubdomainPatternMatchesNeitherApexNorSuffixImpostor(String candidate) {
    assertThat(NetworkHostMatcher.matches("*.example.com", candidate))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"other.com", "EXAMPLE.COM.evil", "ample.com"})
  void anExactPatternMatchesOnlyItself(String candidate) {
    assertThat(NetworkHostMatcher.matches("example.com", candidate))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"EXAMPLE.com", "example.COM"})
  void matchingIgnoresCase(String candidate) {
    assertThat(NetworkHostMatcher.matches("Example.Com", candidate))
        .isTrue();
  }

}
