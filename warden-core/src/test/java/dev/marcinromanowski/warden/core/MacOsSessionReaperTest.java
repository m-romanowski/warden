package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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

  @Test
  void signatureMissingInTheFirstLookAfteraStaleKillDoesNotForgetTheVerifiedMember() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = 1;
    kernel.prefixesAhead.put(500, new ArrayList<>(List.of(64, 64, 17, 64)));

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::version)
        .containsExactly(80, 81);
    assertThat(result.scans())
        .isEqualTo(4);
    assertThat(result.killed())
        .isEqualTo(1);
    assertThat(result.signatureRecoveries())
        .isEqualTo(1);
    assertThat(kernel.current.zombie())
        .isTrue();
  }

  @Test
  void verifiedMemberOmittedFromTheNextListingIsStillReadAndKilled() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    Map<Integer, MacOsProcessSnapshot> verified = new LinkedHashMap<>();
    kernel.failAtQuery = 2;

    assertThat(new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT, MacOsSessionMembershipTest.SIGNATURE,
        Duration.ofSeconds(1), verified)
        .run())
        .isInstanceOf(ReapUnreadable.class);
    kernel.omitCurrentFromListing = true;

    MacOsSessionReapResult result = ended(new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
        MacOsSessionMembershipTest.SIGNATURE, Duration.ofSeconds(1), verified)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(result.scans())
        .isEqualTo(2);
    assertThat(kernel.current.zombie())
        .isTrue();
    assertThat(verified)
        .isEmpty();
  }

  @Test
  void verifiedMemberUnderAnotherEffectiveUidRefusesAgainInTheNextReap() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    Map<Integer, MacOsProcessSnapshot> verified = new LinkedHashMap<>();
    kernel.setuidAtRead = 3;

    MacOsReapOutcome first = new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
        MacOsSessionMembershipTest.SIGNATURE, Duration.ofSeconds(1), verified)
        .run();
    MacOsReapOutcome second = new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
        MacOsSessionMembershipTest.SIGNATURE, Duration.ofSeconds(1), verified)
        .run();

    assertThat(refusal(first))
        .isEqualTo("macOS verified session process pid=500 uniqueId=101 changed its effective uid from 501 to 0");
    assertThat(refusal(second))
        .isEqualTo(first.scan()
            .reason());
    assertThat(second.pids())
        .containsExactly(500L);
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void retryBetweenNegativeAnswersKeepsTheVerifiedMemberUntilItsSignatureReturns() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.sandboxAnswersAhead.put(500, new ArrayList<>(List.of(1, 0, -1, 0, 1)));

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(result.scans())
        .isEqualTo(5);
    assertThat(kernel.current.zombie())
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void undecidedScanPausesWithinItsBudgetWithAnInterruptSetAside(boolean interrupted) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    permanentMissingSignature(kernel, 500, false);
    List<Long> pauses = new ArrayList<>();
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    try {
      MacOsReapOutcome outcome = new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
          MacOsSessionMembershipTest.SIGNATURE, Duration.ofMillis(6), new LinkedHashMap<>(), () -> kernel.now,
          pause -> {
            assertThat(Thread.currentThread().isInterrupted())
                .isFalse();
            pauses.add(pause);
            kernel.now += pause;
          })
          .run();

      assertThat(outcome)
          .isInstanceOf(ReapDeadline.class);
      assertThat(pauses)
          .containsExactly(Duration.ofMillis(1)
              .toNanos());
      assertThat(kernel.listings)
          .isEqualTo(1);
      assertThat(Thread.currentThread().isInterrupted())
          .isEqualTo(interrupted);
    } finally {
      Thread.interrupted();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void scanThatSignalledOrFoundaStaleTokenStartsTheNextScanWithoutPausing(boolean stale) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execsBeforeKill = stale ? 1 : 0;
    List<Long> pauses = new ArrayList<>();

    ended(new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT, MacOsSessionMembershipTest.SIGNATURE,
        Duration.ofSeconds(1), new LinkedHashMap<>(), () -> kernel.now, pauses::add)
        .run());

    assertThat(pauses)
        .isEmpty();
    assertThat(kernel.signals)
        .hasSize(stale ? 2 : 1);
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

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void signatureMissingInTheSecondLookAndBackInTheNextScanEndsWithOneKill(boolean notSandboxed) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    missingSignature(kernel, 500, notSandboxed, false);
    kernel.execAtQuery = notSandboxed ? 2 : 3;

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::version)
        .containsExactly(81);
    assertThat(result.scans())
        .isEqualTo(3);
    assertThat(result.killed())
        .isEqualTo(1);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void signatureMissingInTheSecondLookAndTheNextFirstLookDoesNotEndTheSessionBeforeItReturns(boolean notSandboxed) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    missingSignature(kernel, 500, notSandboxed, true);

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(result.scans())
        .isEqualTo(4);
    assertThat(kernel.current.zombie())
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void signatureThatNeverReturnsIsUndecidedAtTheDeadlineWithItsAnswerAndBothPidVersions(boolean notSandboxed) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    MacOsProcessSnapshot latest = new MacOsProcessSnapshot(500, 501, 2, 101, 81);
    kernel.current = null;
    kernel.listedAhead.put(500, new ArrayList<>(List.of(MacOsProcessRead.answered(
        new MacOsProcessSnapshot(500, 501, 2, 101, 80)), MacOsProcessRead.answered(latest))));
    permanentMissingSignature(kernel, 500, notSandboxed);

    MacOsReapOutcome outcome = deadlined(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOf(ReapDeadline.class);
    assertThat(outcome.scan().reason())
        .contains("did not reach an empty session before its deadline")
        .contains("pid=500 uniqueId=101")
        .contains(notSandboxed ? "not sandboxed" : "first wrong bit=17")
        .contains("verified pidVersion=81, pidVersion=81");
    assertThat(outcome.scan().pids())
        .containsExactly(500L);
    assertThat(outcome.pids())
        .containsExactly(500L);
    assertThat(kernel.signals)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void signatureMismatchNamesThePidVersionsOfBothLooks(boolean notSandboxed) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    kernel.listedAhead.put(500, new ArrayList<>(List.of(
        MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 2, 101, 80)),
        MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 2, 101, 80)),
        MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 2, 101, 81)),
        MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 2, 101, 82)))));
    permanentMissingSignature(kernel, 500, notSandboxed);

    MacOsReapOutcome outcome = new MacOsSessionReaper(kernel, MacOsSessionMembershipTest.ROOT,
        MacOsSessionMembershipTest.SIGNATURE, Duration.ofMillis(notSandboxed ? 4 : 5), () -> kernel.now)
        .run();

    assertThat(outcome.scan().reason())
        .contains(notSandboxed ? "not sandboxed" : "first wrong bit=17")
        .contains("verified pidVersion=80, pidVersion=" + (notSandboxed ? 81 : 82));
    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void inspectionFailureInTheNextScanCarriesTheUndecidedSignature() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    permanentMissingSignature(kernel, 500, false);
    kernel.failAtQuery = 3;

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOf(ReapUnreadable.class);
    assertThat(outcome.scan().reason())
        .contains("inspection refused, after macOS verified session process pid=500 uniqueId=101")
        .contains("first wrong bit=17");
    assertThat(outcome.pids())
        .containsExactly(500L);
    assertThat(kernel.signals)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"gone", "zombie", "reused"})
  void undecidedMemberThatIsGoneOrZombieOrReplacedEndsWithoutaSignal(String settled) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    MacOsProcessSnapshot member = new MacOsProcessSnapshot(500, 501, 2, 101, 80);
    MacOsProcessRead last = switch (settled) {
      case "gone" -> MacOsProcessRead.gone();
      case "zombie" -> MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 5, 101, 81));
      default -> MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 2, 102, 81));
    };
    kernel.listedAhead.put(500, new ArrayList<>(List.of(MacOsProcessRead.answered(member),
        MacOsProcessRead.answered(member), MacOsProcessRead.answered(member), MacOsProcessRead.answered(member), last)));
    permanentMissingSignature(kernel, 500, false);

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(result.scans())
        .isEqualTo(2);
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
  void memberListedAfterAnUndecidedMemberGetsItsKillInTheSameScan() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.listedAhead.put(600, new ArrayList<>(List.of(MacOsProcessRead.answered(MEMBER))));
    kernel.prefixesAhead.put(600, new ArrayList<>(List.of(64, 0)));

    MacOsReapOutcome outcome = deadlined(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOf(ReapDeadline.class);
    assertThat(outcome.scan().reason())
        .contains("pid=600 uniqueId=150", "first wrong bit=0");
    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(500);
    assertThat(kernel.current.zombie())
        .isTrue();
    assertThat(kernel.signalListings)
        .containsExactly(1);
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

  @ParameterizedTest
  @ValueSource(ints = {1, 2, 20})
  void memberThatForksAndEndsBetweenItsListingAndItsLookIsFoundThroughItsChild(int hops) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    hopAfterEachListing(kernel, hops);

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(500 + hops);
    assertThat(result.killed())
        .isEqualTo(1);
  }

  @Test
  void chainThatHopsAfterEveryListingUntilTheDeadlineIsNeverReportedAsEnded() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    hopAfterEachListing(kernel, Integer.MAX_VALUE);

    MacOsReapOutcome outcome = reaper(kernel)
        .run();

    assertThat(outcome)
        .isInstanceOf(ReapDeadline.class);
    assertThat(outcome.scan()
        .reason())
        .contains("its last scan had no time to look at [pid=" + (kernel.current.pid() - 1) + "]");
    assertThat(outcome.pids())
        .isEmpty();
  }

  @Test
  void strangerThatStartsDuringTheScanIsLookedAtOnceAndDoesNotKeepTheCleanupGoing() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.prefix = 0;
    kernel.afterListing = () -> kernel.listedAhead.put(700,
        List.of(MacOsProcessRead.answered(new MacOsProcessSnapshot(700, 501, 2, 300, 120))));

    MacOsSessionReapResult result = ended(reaper(kernel)
        .run());

    assertThat(List.of(result.scans(), result.killed(), kernel.listings, kernel.sandboxQueries))
        .containsExactly(1, 0, 3, 2);
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 17})
  void linkThatReadsAsaLivingStrangerWhileItGoesAwayStillLeadsToItsChild(int wrongPrefix) {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    kernel.listedAhead.put(600, List.of(MacOsProcessRead.answered(MEMBER)));
    kernel.prefixesAhead.put(600, List.of(wrongPrefix));
    kernel.afterListing = () -> {
      if (kernel.listings == 1) {
        kernel.current = new MacOsProcessSnapshot(700, 501, 2, 300, 120);
      }
    };

    ended(reaper(kernel)
        .run());

    assertThat(kernel.signalIdentities)
        .extracting(MacOsProcessSnapshot::pid)
        .containsExactly(700);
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

  private static void hopAfterEachListing(StubMacOsProcessAccess kernel, int hops) {
    kernel.afterListing = () -> {
      MacOsProcessSnapshot link = kernel.current;
      if (link.pid() - 500 < hops && !link.zombie()) {
        kernel.current = new MacOsProcessSnapshot(link.pid() + 1, link.uid(), link.state(), link.uniqueId() + 1, link.version() + 1);
      }
    };
  }

  private static List<MacOsProcessRead> memberThatChangesItsEffectiveUid() {
    return new ArrayList<>(List.of(MacOsProcessRead.answered(MEMBER), MacOsProcessRead.answered(MEMBER),
        StubMacOsProcessAccess.readWithoutSameUserCheck(new MacOsProcessSnapshot(600, 0, 2, 150, 90))));
  }

  private static void missingSignature(StubMacOsProcessAccess kernel, int pid, boolean notSandboxed, boolean nextFirstLook) {
    List<Integer> answers = new ArrayList<>(List.of(notSandboxed ? 1 : 64, notSandboxed ? 0 : 17));
    if (nextFirstLook) {
      answers.add(notSandboxed ? 0 : 17);
    }
    answers.add(notSandboxed ? 1 : 64);
    (notSandboxed ? kernel.sandboxAnswersAhead : kernel.prefixesAhead)
        .put(pid, answers);
  }

  private static void permanentMissingSignature(StubMacOsProcessAccess kernel, int pid, boolean notSandboxed) {
    (notSandboxed ? kernel.sandboxAnswersAhead : kernel.prefixesAhead)
        .put(pid, new ArrayList<>(List.of(notSandboxed ? 1 : 64, notSandboxed ? 0 : 17)));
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
