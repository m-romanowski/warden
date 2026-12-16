package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class EndConfirmedTest {

  private static final int ROOT = 42;

  @TempDir
  private Path temporary;

  @Test
  void refusesaMissingWitness() {
    assertThatThrownBy(() -> new EndConfirmed(null, SandboxEndScanOutcome.empty()))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("confirmed must not be null");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void realConfirmOfaRootlessOwnerNamesItsTargetWithaNotRunScanAndClosesEnrollmentOnlyOnThatOwner() throws Exception {
    MacOsSessionOwner confirmedOwner = TestEndProofs.rootless(Files.createDirectory(temporary.resolve("confirmed")));
    MacOsSessionOwner otherOwner = TestEndProofs.rootless(Files.createDirectory(temporary.resolve("other")));
    try {
      TestSessionTarget target = new TestSessionTarget(confirmedOwner);

      EndConfirmed proof = TestEndProofs.confirmed(target);

      assertThat(proof.target())
          .isSameAs(target);
      assertThat(proof.scan())
          .isEqualTo(SandboxEndScanOutcome.notRun());
      assertThatThrownBy(() -> confirmedOwner.enroll(ROOT))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessage("macOS session enrollment is closed, its end was already confirmed");
      otherOwner.enroll(ROOT);
      assertThat(otherOwner.metadata()
          .root())
          .isPresent();
    } finally {
      TestSessions.release(confirmedOwner);
      TestSessions.release(otherOwner);
    }
  }
}
