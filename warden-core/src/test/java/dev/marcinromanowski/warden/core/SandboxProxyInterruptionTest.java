package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class SandboxProxyInterruptionTest {

  @Test
  void theProxySharedByLinuxAndMacOsFinishesAnInterruptedStartAndKeepsTheFlagForTheLaunchToRefuse() {
    try {
      Thread.currentThread()
          .interrupt();
      SandboxProxyServer proxy = SessionSocketTestSupport.proxy("session", _ -> {});
      final boolean kept = Thread.currentThread()
          .isInterrupted();
      Thread.interrupted();
      proxy.close();

      assertThat(proxy.port())
          .isPositive();
      assertThat(kept)
          .isTrue();
    } finally {
      Thread.interrupted();
    }
  }
}
