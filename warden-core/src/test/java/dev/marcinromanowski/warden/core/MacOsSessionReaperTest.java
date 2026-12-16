package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MacOsSessionReaperTest {
  private static final MacOsProcessSnapshot MEMBER = new MacOsProcessSnapshot(600, 501, 2, 150, 90);

  @Test
  void memberIsReadAgainInFullBeforeItsKillWhichGoesToItsLatestPidVersion() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execAtQuery = 2;

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(kernel.signalIdentities)
        .containsExactly(new MacOsProcessSnapshot(500, 501, 2, 101, 81));
    assertThat(kernel.signatureQueries)
        .isEqualTo(2);
    assertThat(List.of(result.scans(), result.killed(), result.mismatches()))
        .containsExactly(2, 1, 0);
  }

  @Test
  void staleTokenAtTheKillLeavesTheMemberToTheNextScanWhichKillsItsLatestPidVersion() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = 1;

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9, 9);
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::version)
        .containsExactly(80, 81);
    assertThat(kernel.current.zombie())
        .isTrue();
    assertThat(List.of(result.scans(), result.killed(), result.mismatches()))
        .containsExactly(3, 1, 0);
  }

  @ParameterizedTest
  @ValueSource(ints = {3, 4})
  void memberSeenUnderAnotherEffectiveUidByItsPreKillReadGetsNoSignalAndRefusesOnceTheScanEnds(int read) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.setuidAtRead = read;

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=500 uniqueId=101 changed its effective uid from 501 to 0");
    assertThat(kernel.signals)
        .isEmpty();
    assertThat(kernel.current)
        .isEqualTo(new MacOsProcessSnapshot(500, 0, 2, 101, 80));
  }

  @Test
  void memberListedAfterOneSeenUnderAnotherEffectiveUidStillGetsItsKillBeforeTheRefusal() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, memberThatChangesItsEffectiveUid());

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=600 uniqueId=150 changed its effective uid from 501 to 0");
    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(500);
    assertThat(kernel.current.zombie())
        .isTrue();
  }

  @Test
  void processThatTookTheMembersPidBeforeThePreKillReadGetsNoSignalAndCountsAsaMismatch() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.replacementAtRead = 3;

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .isEmpty();
    assertThat(List.of(result.scans(), result.killed(), result.mismatches()))
        .containsExactly(2, 0, 1);
  }

  @Test
  void memberWhosePidComesBackUnderAnotherEffectiveUidWithAnotherUniqueIdIsaSilentMismatch() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.rootReplacementAtRead = 3;

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(List.of(result.scans(), result.killed(), result.mismatches()))
        .containsExactly(2, 0, 1);
    assertThat(kernel.signals)
        .isEmpty();
    assertThat(kernel.current)
        .isEqualTo(new MacOsProcessSnapshot(500, 0, 2, 102, 81));
  }

  @Test
  void inspectionFailureAtThePreKillReadIsReportedWithNoSignalSent() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.failAtQuery = 2;

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("inspection refused");
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void signatureThatChangedUnderTheSameProcessBeforeItsKillKeepsTheSessionForRecovery() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.dropSignatureAtQuery = 2;

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=500 uniqueId=101 changed its signature under a verified process identity");
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void killRefusalIsReportedAfterTheOnlySignalSent() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.killError = 1;

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=500 uniqueId=101 refused its KILL with errno=1");
    assertThat(kernel.signals)
        .containsExactly(9);
  }

  @Test
  void sightingsOfDifferentKindsInOneScanAreAllNamedSeparatedByCommas() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, memberThatChangesItsEffectiveUid());
    kernel.killError = 1;

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=600 uniqueId=150 changed its effective uid from 501 to 0, "
            + "pid=500 uniqueId=101 refused its KILL with errno=1");
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(500);
  }

  @Test
  void memberListedAfterOneWhoseSignatureChangedStillGetsItsKillBeforeTheRefusal() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, new ArrayList<>(List.of(MacOsProcessRead.answered(MEMBER))));
    kernel.prefixesAhead.put(600, new ArrayList<>(List.of(64, 0)));

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=600 uniqueId=150 changed its signature under a verified process "
            + "identity");
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(500);
    assertThat(kernel.current.zombie())
        .isTrue();
  }

  @Test
  void scanAfteraSightingStillFindsAndKillsaChildForkedAfterTheFirstListing() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, memberThatChangesItsEffectiveUid());
    kernel.childAfterKill = true;

    assertThat(refusal(reaper(kernel).run()))
        .isEqualTo("macOS verified session process pid=600 uniqueId=150 changed its effective uid from 501 to 0");
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(500, 501);
    assertThat(kernel.current.zombie())
        .isTrue();
  }

  @Test
  void inspectionFailureAfteraSightingCarriesTheSightingInItsMessage() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, memberThatChangesItsEffectiveUid());
    kernel.failAtQuery = 2;

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(refusal(outcome))
        .isEqualTo("inspection refused, after macOS verified session process pid=600 uniqueId=150 changed its effective "
            + "uid from 501 to 0");
    assertThat(outcome)
        .isInstanceOfSatisfying(ReapUnreadable.class, unreadable -> assertThat(unreadable.cause())
            .isInstanceOf(IllegalStateException.class));
    assertThat(outcome.pids())
        .containsExactly(600L);
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void deadlineNamesEveryMemberWhoseTokenItsLastScanFoundStale() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = Integer.MAX_VALUE;
    kernel.listedAhead.put(600, new ArrayList<>(List.of(MacOsProcessRead.answered(MEMBER))));

    assertThat(refusal(deadlined(kernel).run()))
        .isEqualTo("macOS session cleanup did not reach an empty session before its deadline, its last scan found a "
            + "stale token for [pid=600, pid=500]");
  }

  @Test
  void deadlineNamesTheFirstStaleMembersAndCountsTheRest() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = Integer.MAX_VALUE;
    for (int member = 0; member < 600; member++) {
      kernel.listedAhead.put(1000 + member, new ArrayList<>(List.of(MacOsProcessRead.answered(new MacOsProcessSnapshot(1000 + member,
          501, 2, 2000 + member, 90)))));
    }

    assertThat(refusal(deadlined(kernel).run()))
        .startsWith("macOS session cleanup did not reach an empty session before its deadline, its last scan found a "
            + "stale token for [pid=1000, pid=1001, ")
        .endsWith(", pid=1007 and 593 more]");
  }

  @Test
  void deadlineNamesaMemberItsLastScanKilledWhileItIsStillListed() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.outlivesKill = true;

    assertThat(refusal(deadlined(kernel).run()))
        .isEqualTo("macOS session cleanup did not reach an empty session before its deadline, its last scan signalled "
            + "[pid=500]");
    assertThat(kernel.signals)
        .hasSizeGreaterThan(1)
        .containsOnly(9);
  }

  @Test
  void theNewChildAfterTheFirstPassIsCollectedBeforeTheSessionIsEmpty() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.childAfterKill = true;

    assertThat(ended(reaper(kernel).run()).killed())
        .isEqualTo(2);
    assertThat(kernel.signals)
        .containsExactly(9, 9);
  }

  @Test
  void memberWhoseEveryTokenIsStaleEndsAtTheDeadlineAndKeepsAnInterruptThatArrived() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = Integer.MAX_VALUE;
    kernel.interruptOnKill = true;
    try {
      assertThat(refusal(deadlined(kernel).run()))
          .isEqualTo("macOS session cleanup did not reach an empty session before its deadline, its last scan found a "
              + "stale token for [pid=500]");
      assertThat(Thread.currentThread().isInterrupted())
          .isTrue();
      assertThat(kernel.signals)
          .hasSizeGreaterThan(1)
          .containsOnly(9);
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void listedProcessNowRunningUnderAnotherEffectiveUidIsSkippedAndTheMemberListedAfterItIsStillKilled() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(600, 0, 2, 150, 90)))));

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9);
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

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(List.of(result.scans(), result.killed(), result.mismatches()))
        .containsExactly(2, 0, 0);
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

    assertThat(refusal(deadlined(kernel).run()))
        .contains("did not reach an empty session before its deadline")
        .contains("pid=602, uid=501");
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void deadlineNamesOnlyTheProcessesItsLastScanCouldNotDecide() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    kernel.listedAhead.put(603, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(603, 501, 2, 153, 94)),
        MacOsProcessRead.gone())));
    kernel.listedAhead.put(602, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(602, 501, 2, 152, 93)))));
    kernel.listedAhead.put(604, new ArrayList<>(List.of(
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(604, 501, 2, 154, 95)))));

    assertThat(refusal(deadlined(kernel).run()))
        .contains("did not reach an empty session before its deadline, its last scan could not decide [")
        .contains("pid=602, uid=501")
        .contains("pid=604, uid=501")
        .doesNotContain("pid=603");
  }

  @Test
  void endOnTheSameBootIsEndedWithAnEmptyScan() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOf(ReapEnded.class);
    assertThat(outcome.scan())
        .isEqualTo(SandboxEndScanOutcome.empty());
    assertThat(kernel.signals)
        .containsExactly(9);
  }

  @Test
  void recordOfAnotherBootIsEndedWithAnEmptyScanAndNoListing() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.boot = UUID.fromString("00000000-0000-0000-0000-000000000002");

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isEqualTo(new ReapEnded(SandboxEndScanOutcome.empty(), new MacOsSessionReapResult(0, 0, 0)));
    assertThat(kernel.listings)
        .isZero();
  }

  @Test
  void deadlineAfterOneScanCarriesWhatItsLastScanLeft() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = Integer.MAX_VALUE;

    MacOsReapOutcome outcome = deadlined(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOf(ReapDeadline.class);
    assertThat(outcome.scan()
        .kind())
        .isEqualTo(SandboxEndScanKind.CARRYING);
    assertThat(outcome.scan()
        .pids())
        .containsExactly(500L);
    assertThat(outcome.pids())
        .containsExactly(500L);
  }

  @Test
  void deadlineBeforeAnyScanIsNotRunAndListsNothing() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();

    MacOsReapOutcome outcome = new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
        MacOsSessionMembershipTest.SIGNATURE, Duration.ZERO, () -> kernel.now)
        .run();

    assertThat(outcome)
        .isEqualTo(new ReapDeadline(SandboxEndScanOutcome.notRun(), List.of()));
    assertThat(kernel.listings)
        .isZero();
  }

  @Test
  void sightingCarriesTheSightedPidInItsScanAndItsPids() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.killError = 1;

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isEqualTo(new ReapSighted(SandboxEndScanOutcome.carrying(List.of(500L),
            "macOS verified session process pid=500 uniqueId=101 refused its KILL with errno=1"), List.of(500L)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"listing", "signal", "boot"})
  void kernelCallThatThrowsIsUnreadableWithItsCause(String call) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    IllegalStateException refused = new IllegalStateException(call + " refused");
    switch (call) {
      case "listing" -> kernel.listingFailure = refused;
      case "signal" -> kernel.signalFailure = refused;
      default -> kernel.bootFailure = refused;
    }

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOfSatisfying(ReapUnreadable.class, unreadable -> assertThat(unreadable.cause())
            .isSameAs(refused));
    assertThat(outcome.scan()
        .kind())
        .isEqualTo(SandboxEndScanKind.UNREADABLE);
    assertThat(outcome.scan()
        .cause())
        .containsSame(refused);
    assertThat(outcome.pids())
        .isEmpty();
  }

  @Test
  void inspectionThatThrowsIsUnreadableWithItsCause() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.failAtQuery = 2;

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOfSatisfying(ReapUnreadable.class, unreadable -> assertThat(unreadable.cause())
            .hasMessage("inspection refused"));
    assertThat(outcome.scan()
        .reason())
        .isEqualTo("inspection refused");
  }

  private static List<MacOsProcessRead> memberThatChangesItsEffectiveUid() {
    return new ArrayList<>(List.of(MacOsProcessRead.answered(MEMBER), MacOsProcessRead.answered(MEMBER),
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(600, 0, 2, 150, 90))));
  }

  private static String refusal(MacOsReapOutcome outcome) {
    assertThat(outcome)
        .isNotInstanceOf(ReapEnded.class);
    return outcome.scan()
        .reason();
  }

  private static MacOsSessionReapResult ended(MacOsReapOutcome outcome) {
    assertThat(outcome)
        .isInstanceOf(ReapEnded.class);
    ReapEnded ended = (ReapEnded) outcome;
    return ended.counts();
  }

  private static MacOsSessionReaper deadlined(StubMacOsProcessAccess kernel) {
    return new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT, MacOsSessionMembershipTest.SIGNATURE,
        Duration.ofMillis(12), () -> kernel.now);
  }

  private static MacOsSessionReaper reaper(StubMacOsProcessAccess kernel) {
    return new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT, MacOsSessionMembershipTest.SIGNATURE,
        Duration.ofSeconds(1), () -> kernel.now);
  }
}
