package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.junit.jupiter.api.Test;

class MacOsSessionReaperTest {
  @Test
  void theStoppedIdentityGetsItsFullSignatureRecheckedThenTheSameTokenKillsIt() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();

    MacOsSessionReapResult result = reaper(kernel)
        .run();

    assertThat(kernel.signals)
        .containsExactly(17, 9);
    assertThat(kernel.signalIdentities.getFirst().sameEpoch(kernel.signalIdentities.getLast()))
        .isTrue();
    assertThat(result)
        .isEqualTo(new MacOsSessionReapResult(2, 1, 0, 0));
  }

  @Test
  void anUnacknowledgedStopIsRetriedBeforeKill() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.ignoredStops = 1;

    MacOsSessionReapResult result = reaper(kernel)
        .run();

    assertThat(kernel.signals)
        .containsExactly(17, 17, 9);
    assertThat(result.stopRetries())
        .isEqualTo(1);
  }

  @Test
  void anExecEpochThatChangesDuringStopRequiresAnotherAcknowledgedStop() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execOnStop = true;

    reaper(kernel)
        .run();

    assertThat(kernel.signals)
        .containsExactly(17, 17, 9);
    assertThat(kernel.signalIdentities.get(1).sameEpoch(kernel.signalIdentities.get(2)))
        .isTrue();
    assertThat(kernel.signalIdentities.getFirst().version())
        .isNotEqualTo(kernel.signalIdentities.getLast()
            .version());
  }

  @Test
  void theReplacementGetsNeitherKillNorTheOriginalContinuation() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    MacOsProcessSnapshot original = kernel.current;
    kernel.replaceOnStop = true;

    MacOsSessionReapResult result = reaper(kernel)
        .run();

    assertThat(kernel.signals)
        .containsExactly(17, 19);
    assertThat(kernel.signalIdentities)
        .allMatch(original::sameEpoch);
    assertThat(result.mismatches())
        .isEqualTo(1);
    assertThat(result.killed())
        .isZero();
  }

  @Test
  void anInspectionFailureResumesItsOriginalTokenBeforeReportingTheFailure() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.failQueryWhenStopped = true;

    assertThatThrownBy(() -> reaper(kernel).run())
        .hasMessage("inspection refused");
    assertThat(kernel.signals)
        .containsExactly(17, 19);
    assertThat(kernel.current.stopped())
        .isFalse();
  }

  @Test
  void theChangedSignatureKeepsTheSessionForRecoveryAndContinuesItsOriginalToken() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.dropSignatureOnStop = true;

    assertThatThrownBy(() -> reaper(kernel).run())
        .hasMessageContaining("signature changed");
    assertThat(kernel.signals)
        .containsExactly(17, 19);
  }

  @Test
  void killRefusalStillAttemptsContinuationAndRetainsBothErrors() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.killError = 1;
    kernel.continueError = 1;

    assertThatThrownBy(() -> reaper(kernel).run())
        .hasMessageContaining("KILL refused errno=1")
        .satisfies(failure -> assertThat(failure.getSuppressed())
            .singleElement()
            .satisfies(suppressed -> assertThat(suppressed)
                .hasMessageContaining("CONT refused errno=1")));
    assertThat(kernel.signals)
        .containsExactly(17, 9, 19);
  }

  @Test
  void theNewChildAfterTheFirstPassIsCollectedBeforeTheSessionIsEmpty() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.childAfterKill = true;

    assertThat(reaper(kernel).run().killed())
        .isEqualTo(2);
    assertThat(kernel.signals)
        .containsExactly(17, 9, 17, 9);
  }

  @Test
  void timeoutRestoresAnArrivingInterruptEvenWhenContinuationRefuses() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.neverStop = true;
    kernel.interruptOnStop = true;
    kernel.continueError = 1;
    try {
      assertThatThrownBy(() -> new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
          MacOsSessionMembershipTest.SIGNATURE, Duration.ofMillis(12), () -> kernel.now)
              .run())
          .hasMessageContaining("deadline");
      assertThat(Thread.currentThread().isInterrupted())
          .isTrue();
      assertThat(kernel.signals.getLast())
          .isEqualTo(19);
    } finally {
      Thread.interrupted();
    }
  }

  private static MacOsSessionReaper reaper(StubMacOsProcessAccess kernel) {
    return new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT, MacOsSessionMembershipTest.SIGNATURE,
        Duration.ofSeconds(1), () -> kernel.now);
  }
}
