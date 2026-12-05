package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxLimitsTest {

  @ParameterizedTest
  @ValueSource(ints = {0, -1, SandboxLimits.MAX_PROXY_CONNECTIONS + 1, Integer.MAX_VALUE})
  void refusesaConnectionBoundOutsideItsRange(int connections) {
    assertThatThrownBy(() -> new SandboxLimits(connections))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(String.valueOf(SandboxLimits.MAX_PROXY_CONNECTIONS));
  }

  @ParameterizedTest
  @ValueSource(ints = {1, SandboxLimits.DEFAULT_PROXY_CONNECTIONS, SandboxLimits.MAX_PROXY_CONNECTIONS})
  void keepsaConnectionBoundInsideItsRange(int connections) {
    assertThat(SandboxLimits.defaults()
        .withProxyConnections(connections)
        .proxyConnections())
        .isEqualTo(connections);
  }

  @ParameterizedTest
  @ValueSource(ints = {15, 257, 0, Integer.MAX_VALUE})
  void refusesaPoolSizeOutsideItsRangeNamingIt(int threads) {
    assertThatThrownBy(() -> SandboxLimits.defaults()
        .withProxyThreads(threads))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("proxyThreads must be from 16 to 256, was " + threads);
  }

  @ParameterizedTest
  @ValueSource(ints = {16, 32, 256})
  void keepsaPoolSizeInsideItsRange(int threads) {
    assertThat(SandboxLimits.defaults()
        .withProxyThreads(threads)
        .proxyThreads())
        .isEqualTo(threads);
  }

  @ParameterizedTest
  @ValueSource(ints = {1, SandboxLimits.MAX_PROXY_CONNECTIONS})
  void keepsTheDefaultPoolSizeWhenOnlyTheConnectionBoundIsGiven(int connections) {
    assertThat(new SandboxLimits(connections)
        .proxyThreads())
        .isEqualTo(32);
  }
}
