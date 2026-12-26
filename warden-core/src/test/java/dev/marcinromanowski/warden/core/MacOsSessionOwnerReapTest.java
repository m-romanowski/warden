package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsSessionOwnerReapTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults();

  @TempDir
  private Path temporary;

  private SessionSocketDirectory directory;
  private final List<MacOsSessionOwner> owners = new ArrayList<>();

  @BeforeEach
  void createTheDirectory() {
    directory = TestSessionRoots.newSession(temporary, new StubDirectoryAcl());
  }

  @AfterEach
  void releaseTheOwners() {
    owners.forEach(TestSessions::release);
  }

  @Test
  void confirmWithNoRootClosesEnrollmentSoaLaterEnrollThrowsAndPersistsNothing() throws Exception {
    MacOsSessionOwner owner = created();
    byte[] before = Files.readAllBytes(record());

    MacOsReapOutcome outcome = owner.reapConfirmed(oneMinuteAhead());

    assertThat(outcome)
        .isEqualTo(new ReapEnded(SandboxEndScanOutcome.notRun(), new MacOsSessionReapResult(0, 0, 0)));
    assertThatThrownBy(() -> owner.enroll(42))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("macOS session enrollment is closed, its end was already confirmed");
    assertThat(Files.readAllBytes(record()))
        .isEqualTo(before);
    assertThat(owner.metadata()
        .root())
        .isEmpty();
  }

  @Test
  void enrolledRootWithNoMemberLeftIsEndedByItsScan() {
    MacOsSessionOwner owner = created();
    owner.enroll(42);

    MacOsReapOutcome outcome = owner.reapConfirmed(oneMinuteAhead());

    assertThat(outcome)
        .isEqualTo(new ReapEnded(SandboxEndScanOutcome.empty(), new MacOsSessionReapResult(1, 0, 0)));
  }

  @Test
  void signatureMissingInTheNextReapIsStillRememberedAfterAnInspectionFailure() throws Exception {
    TestSessions.abandoned(directory.path(), TIMEOUTS, Optional.empty(), true);
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = new MacOsProcessSnapshot(500, 501, 2, 201, 80);
    kernel.failAtQuery = 3;
    kernel.prefixesAhead.put(500, new ArrayList<>(List.of(64, 17, 17, 64)));
    List<String> diagnostics = new ArrayList<>();
    MacOsSessionOwner owner = TestOwners.recover(directory.path(), new StubDirectoryAcl(), () -> kernel,
        Duration.ofSeconds(3), diagnostics::add)
        .orElseThrow();
    owners.add(owner);
    try {
      MacOsReapOutcome first = owner.reapConfirmed(oneMinuteAhead());
      MacOsReapOutcome second = owner.reapConfirmed(oneMinuteAhead());

      assertThat(first)
          .isInstanceOf(ReapUnreadable.class);
      assertThat(second)
          .isInstanceOf(ReapEnded.class);
      assertThat(first.pids())
          .containsExactly(500L);
      assertThat(first.scan().reason())
          .contains("inspection refused", "first wrong bit=17");
      assertThat(kernel.signals)
          .containsExactly(9);
      assertThat(kernel.current.zombie())
          .isTrue();
      assertThat(diagnostics)
          .contains("macOS session cleanup scans=3 killed=1 identity-mismatches=0 signature-recoveries=1");
    } finally {
      kernel.current = null;
    }
  }

  @Test
  void retiredRecordIsEndedWithNoScan() throws Exception {
    MacOsSessionOwner owner = created();
    owner.enroll(42);
    MacOsSessionOwner.retire(TestEndProofs.confirmed(new TestSessionTarget(owner)));

    MacOsReapOutcome outcome = owner.reapConfirmed(oneMinuteAhead());

    assertThat(outcome.scan())
        .isEqualTo(SandboxEndScanOutcome.notRun());
    assertThat(MacOsSessionMetadata.decode(directory.path(), Files.readAllBytes(record()), new StubDirectoryAcl())
        .retired())
        .isTrue();
  }

  @Test
  void kernelThatCannotBeOpenedIsUnreadableWithItsCause() throws Exception {
    TestSessions.abandoned(directory.path(), TIMEOUTS, Optional.empty(), true);
    IllegalStateException unopened = new IllegalStateException("no process table");
    MacOsSessionOwner recovered = TestOwners.recover(directory.path(), new StubDirectoryAcl(), () -> {
      throw unopened;
    }, Duration.ofSeconds(3), _ -> {})
        .orElseThrow();

    MacOsReapOutcome outcome = recovered.reapConfirmed(oneMinuteAhead());

    assertThat(outcome)
        .isInstanceOfSatisfying(ReapUnreadable.class, unreadable -> assertThat(unreadable.cause())
            .isSameAs(unopened));
    assertThat(outcome.scan()
        .kind())
        .isEqualTo(SandboxEndScanKind.UNREADABLE);
  }

  @Test
  void markerThatChangedIsUnreadableWithNoScanAndItsCauseAndItsCloseKeepsTheLease() throws Exception {
    MacOsSessionOwner owner = created();
    owners.remove(owner);
    owner.enroll(42);
    Files.delete(owner.metadata()
        .signature()
        .paths()
        .getFirst());

    MacOsReapOutcome outcome = owner.reapConfirmed(oneMinuteAhead());

    assertThat(outcome)
        .isInstanceOf(ReapUnreadable.class);
    assertThat(outcome.scan())
        .isEqualTo(SandboxEndScanOutcome.notRun());
    assertThatThrownBy(() -> TestSessions.release(owner))
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(TestLeases.answer(directory.path()))
        .isEqualTo("BUSY");
  }

  @Test
  void retireOfaNullProofThrowsAndLeavesTheRecordAsItWas() throws Exception {
    created();
    byte[] before = Files.readAllBytes(record());

    assertThatThrownBy(() -> MacOsSessionOwner.retire(null))
        .isInstanceOf(NullPointerException.class);
    assertThat(Files.readAllBytes(record()))
        .isEqualTo(before);
  }

  private static long oneMinuteAhead() {
    return System.nanoTime() + Duration.ofMinutes(1)
        .toNanos();
  }

  private MacOsSessionOwner created() {
    MacOsSessionOwner owner = TestOwners.create(directory.path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new,
        TIMEOUTS, _ -> {});
    owners.add(owner);
    return owner;
  }

  private Path record() {
    return directory.path()
        .resolve(MacOsSessionMetadata.FILE_NAME);
  }
}
