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
        .isEqualTo(Duration.ofSeconds(10))
        .isEqualTo(defaults.shutdownWait());
  }

  @Test
  void everyCloseBoundCountsThePortKeeperReleaseTheCallerSets() {
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withPortKeeperRelease(SandboxTimeouts.MAXIMUM_PORT_KEEPER_RELEASE);
    Duration added = SandboxTimeouts.MAXIMUM_PORT_KEEPER_RELEASE.minus(SandboxTimeouts.DEFAULT_PORT_KEEPER_RELEASE);

    assertThat(ControlPlanePortWait.gracefulClose(longest))
        .isEqualTo(Duration.ofSeconds(34 + 6)
            .plus(added));
    assertThat(ControlPlanePortWait.forcedClose(longest))
        .isEqualTo(Duration.ofSeconds(29 + 6)
            .plus(added));
    assertThat(ControlPlanePortWait.hookClose(longest))
        .isEqualTo(SandboxTimeouts.DEFAULT_SHUTDOWN_WAIT);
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
  void hookCloseIsTheShutdownWaitWhateverTheOtherTimeouts() {
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofHours(1))
        .withBindGuardCloseWait(Duration.ofHours(1))
        .withShutdownWait(Duration.ofSeconds(3));

    assertThat(ControlPlanePortWait.hookClose(longest))
        .isEqualTo(Duration.ofSeconds(3));
  }

  @Test
  void derivedWaitFollowsaShutdownWaitLongerThanTheGracefulCloseWithItsMargin() {
    SandboxTimeouts hooked = SandboxTimeouts.defaults()
        .withShutdownWait(SandboxTimeouts.MAXIMUM_SHUTDOWN_WAIT);

    assertThat(ControlPlanePortWait.effective(hooked))
        .isEqualTo(SandboxTimeouts.MAXIMUM_SHUTDOWN_WAIT.plusSeconds(2));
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
