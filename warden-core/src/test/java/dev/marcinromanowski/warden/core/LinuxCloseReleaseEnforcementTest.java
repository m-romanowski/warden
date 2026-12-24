package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class LinuxCloseReleaseEnforcementTest {
  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void anInterruptedCloseRemovesTheSessionItsProfilesAndItsLock(boolean interrupted, @TempDir Path temporary) throws Exception {
    SandboxedProcess payload = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(SandboxLaunchRequest.command("/bin/sleep", "60")
        .sandboxRoot(temporary)
            .logFile(temporary.resolve("payload.log")
            .toFile())
            .build());
    var field = BwrapSandboxedProcess.class.getDeclaredField("session");
    field.setAccessible(true);
    BwrapSession session = (BwrapSession) field.get(payload);
    String id = session.root()
        .getFileName()
        .toString();
    try {
      assertThat(session.root())
          .isDirectory();
      assertThat(profiles())
          .contains("warden-sandbox-" + id);
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      payload.close();
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isEqualTo(interrupted);
      Thread.interrupted();
      assertThat(session.root())
          .doesNotExist();
      assertThat(session.root()
          .resolveSibling(id + ".lock"))
          .doesNotExist();
      assertThat(profiles())
          .doesNotContain("warden-sandbox-" + id, "warden-denies-" + id, "warden-bwrap-" + id, "warden-unpriv-" + id);
      Files.createDirectory(session.root());
      try (BwrapSessionLock lock = BwrapSessionLock.tryAcquire(session.root())
          .orElseThrow()) {
        assertThat(lock)
            .isNotNull();
      }
      Files.delete(session.root());
      System.out.println("LINUX RELEASE interrupted=" + interrupted + " session-and-profiles-removed=true");
    } finally {
      Thread.interrupted();
      payload.close();
    }
  }

  private static String profiles() throws Exception {
    var result = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/bin/cat", "/sys/kernel/security/apparmor/profiles"));
    assertThat(result.exitCode())
        .isZero();
    return result.output();
  }
}
