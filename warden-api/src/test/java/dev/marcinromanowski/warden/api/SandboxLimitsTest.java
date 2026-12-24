package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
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

  @ParameterizedTest
  @ValueSource(ints = {0, -1, 51, Integer.MIN_VALUE, Integer.MAX_VALUE})
  void refusesaNumberOfControlPlaneConnectionsOutsideItsRangeNamingIt(int connections) {
    assertThatThrownBy(() -> SandboxLimits.defaults()
        .withControlPlaneConnections(connections))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("controlPlaneConnections must be from 1 to 50, was " + connections);
  }

  @ParameterizedTest
  @ValueSource(ints = {1, 4, 20, 50})
  void keepsaNumberOfControlPlaneConnectionsInsideItsRange(int connections) {
    assertThat(SandboxLimits.defaults()
        .withControlPlaneConnections(connections)
        .controlPlaneConnections())
        .isEqualTo(connections);
  }

  @Test
  void givesFourControlPlaneConnectionsToaCallerThatNamesNone() {
    assertThat(List.of(SandboxLimits.defaults(), new SandboxLimits(1), new SandboxLimits(1, 16)))
        .extracting(SandboxLimits::controlPlaneConnections)
        .containsOnly(4);
  }

  @Test
  void everyLimitReplacedKeepsTheOthers() {
    assertThat(SandboxLimits.defaults()
        .withControlPlaneConnections(7)
        .withProxyThreads(17)
        .withProxyConnections(9))
        .isEqualTo(new SandboxLimits(9, 17, 7));
    assertThat(new SandboxLimits(9, 17, 7)
        .withControlPlaneConnections(8))
        .isEqualTo(new SandboxLimits(9, 17, 8));
  }
}
