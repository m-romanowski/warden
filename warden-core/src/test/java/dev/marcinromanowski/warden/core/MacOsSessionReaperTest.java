package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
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

  @Test
  void listedProcessNowRunningUnderAnotherEffectiveUidIsSkippedAndTheMemberListedAfterItIsStillKilled() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(600, 0, 2, 150, 90)))));

    MacOsSessionReapResult result = reaper(kernel)
        .run();

    assertThat(kernel.signals)
        .containsExactly(17, 9);
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsOnly(500);
    assertThat(result.killed())
        .isEqualTo(1);
  }

  @Test
  void processReadWithoutTheSameUserCheckUnderTheLaunchersEffectiveUidIsScannedAgain() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    kernel.listedAhead.put(601, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(601, 501, 2, 151, 91)),
        MacOsProcessRead.answered(new MacOsProcessSnapshot(601, 501, 2, 151, 92)))));
    kernel.sandboxAnswers.put(601, 0);

    MacOsSessionReapResult result = reaper(kernel)
        .run();

    assertThat(result)
        .isEqualTo(new MacOsSessionReapResult(2, 0, 0, 0));
    assertThat(kernel.sandboxQueries)
        .isEqualTo(1);
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void processThatKeepsAnsweringOnlyWithoutTheSameUserCheckIsNamedByTheDeadline() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    kernel.listedAhead.put(602, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(602, 501, 2, 152, 93)))));

    assertThatThrownBy(() -> new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
        MacOsSessionMembershipTest.SIGNATURE, Duration.ofMillis(12), () -> kernel.now)
            .run())
        .hasMessageContaining("did not reach an empty session before its deadline")
        .hasMessageContaining("pid=602, uid=501");
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void stoppedMemberSeenUnderAnotherEffectiveUidRefusesAndGetsItsOriginalTokenContinued() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    final MacOsProcessSnapshot original = kernel.current;
    kernel.setuidOnStop = true;

    assertThatThrownBy(() -> reaper(kernel).run())
        .hasMessage("macOS verified session process pid=500 uniqueId=101 changed its effective uid from 501 to 0");
    assertThat(kernel.signals)
        .containsExactly(17, 19);
    assertThat(kernel.signalIdentities)
        .allMatch(original::sameEpoch);
  }

  private static MacOsSessionReaper reaper(StubMacOsProcessAccess kernel) {
    return new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT, MacOsSessionMembershipTest.SIGNATURE,
        Duration.ofSeconds(1), () -> kernel.now);
  }
}
