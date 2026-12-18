package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class MacOsCloseBoundsTest {

  @Test
  void proxyStopIsThePinnedJettyPoolsStopTimeoutAndTheMargin() {
    assertThat(MacOsCloseBounds.proxyStop())
        .isEqualTo(Duration.ofSeconds(6));
  }

  @Test
  void defaultsGiveTheCloseBoundsOfTheirFormulas() {
    SandboxTimeouts defaults = SandboxTimeouts.defaults();

    assertThat(MacOsCloseBounds.gracefulClose(defaults))
        .isEqualTo(Duration.ofSeconds(34 + 6));
    assertThat(MacOsCloseBounds.forcedClose(defaults))
        .isEqualTo(Duration.ofSeconds(29 + 6));
    assertThat(MacOsCloseBounds.hookClose(defaults))
        .isEqualTo(Duration.ofSeconds(10))
        .isEqualTo(defaults.shutdownWait());
  }

  @Test
  void everyCloseBoundCountsThePortKeeperReleaseTheCallerSets() {
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withPortKeeperRelease(SandboxTimeouts.MAXIMUM_PORT_KEEPER_RELEASE);
    Duration added = SandboxTimeouts.MAXIMUM_PORT_KEEPER_RELEASE.minus(SandboxTimeouts.DEFAULT_PORT_KEEPER_RELEASE);

    assertThat(MacOsCloseBounds.gracefulClose(longest))
        .isEqualTo(Duration.ofSeconds(34 + 6)
            .plus(added));
    assertThat(MacOsCloseBounds.forcedClose(longest))
        .isEqualTo(Duration.ofSeconds(29 + 6)
            .plus(added));
    assertThat(MacOsCloseBounds.hookClose(longest))
        .isEqualTo(SandboxTimeouts.DEFAULT_SHUTDOWN_WAIT);
  }

  @Test
  void hookCloseIsTheShutdownWaitWhateverTheOtherTimeouts() {
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofHours(1))
        .withBindGuardCloseWait(Duration.ofHours(1))
        .withShutdownWait(Duration.ofSeconds(3));

    assertThat(MacOsCloseBounds.hookClose(longest))
        .isEqualTo(Duration.ofSeconds(3));
  }

  @Test
  void everyTimeoutAtTheMaximumSaturatesAtTheMaximumAndStaysaDeadline() {
    Duration most = SandboxTimeouts.MAXIMUM;
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withGracefulShutdown(most)
        .withBindGuardQueryTimeout(most)
        .withBindGuardStillListeningWait(most);

    assertThat(MacOsCloseBounds.gracefulClose(longest))
        .isEqualTo(most);
    assertThatCode(() -> Math.addExact(System.nanoTime(), MacOsCloseBounds.gracefulClose(longest)
        .toNanos()))
        .doesNotThrowAnyException();
  }
}
