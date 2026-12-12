package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class ControlPlanePortWaitTest {

  @Test
  void proxyStopIsThePinnedJettyPoolsStopTimeoutAndTheMargin() {
    assertThat(ControlPlanePortWait.proxyStop())
        .isEqualTo(Duration.ofSeconds(6));
  }

  @Test
  void defaultsGiveTheCloseBoundsOfTheirFormulas() {
    SandboxTimeouts defaults = SandboxTimeouts.defaults();

    assertThat(ControlPlanePortWait.gracefulClose(defaults))
        .isEqualTo(Duration.ofSeconds(34 + 6));
    assertThat(ControlPlanePortWait.forcedClose(defaults))
        .isEqualTo(Duration.ofSeconds(29 + 6));
    assertThat(ControlPlanePortWait.hookClose(defaults))
        .isEqualTo(Duration.ofSeconds(39 + 6));
  }

  @Test
  void derivedWaitIsSixtySecondsWhileTheOwnCloseIsShorter() {
    assertThat(ControlPlanePortWait.effective(SandboxTimeouts.defaults()))
        .isEqualTo(Duration.ofSeconds(60));
  }

  @Test
  void derivedWaitFollowsaLongGracefulCloseWithItsMargin() {
    SandboxTimeouts slow = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofSeconds(60));

    assertThat(ControlPlanePortWait.effective(slow))
        .isEqualTo(ControlPlanePortWait.gracefulClose(slow)
            .plusSeconds(2))
        .isEqualTo(Duration.ofMillis(3500 + 60_000 + 60_000 + 10_000 + 6000 + 60_000 + 2000 + 3500 + 2000));
  }

  @Test
  void hookCloseCapsItsWaitsWhateverTheCallerSets() {
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofHours(1))
        .withBindGuardCloseWait(Duration.ofHours(1));

    assertThat(ControlPlanePortWait.hookClose(longest))
        .isEqualTo(Duration.ofSeconds(49 + 6));
  }

  @Test
  void callersSettingIsUsedAsSetWhateverTheOtherTimeouts() {
    SandboxTimeouts set = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMinutes(10))
        .withControlPlanePortWait(Duration.ofSeconds(1));

    assertThat(ControlPlanePortWait.effective(set))
        .isEqualTo(Duration.ofSeconds(1));
  }

  @Test
  void everyTimeoutAtTheMaximumSaturatesAtTheMaximumAndStaysaDeadline() {
    Duration most = SandboxTimeouts.MAXIMUM;
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withGracefulShutdown(most)
        .withBindGuardQueryTimeout(most)
        .withBindGuardStillListeningWait(most);

    assertThat(ControlPlanePortWait.gracefulClose(longest))
        .isEqualTo(most);
    assertThat(ControlPlanePortWait.effective(longest))
        .isEqualTo(most);
    assertThatCode(() -> Math.addExact(System.nanoTime(), ControlPlanePortWait.effective(longest)
        .toNanos()))
        .doesNotThrowAnyException();
  }
}
