package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
class BwrapCloseInterruptionTest {
  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void theUnloadRefusalKeepsTheSessionReleasesItsLockAndRestoresInterruption(
      boolean interrupted,
      @TempDir Path temporary
  ) throws Exception {
    Path root = Files.createDirectory(temporary.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId()));
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    List<String> reported = new java.util.ArrayList<>();
    BwrapSession session = new BwrapSession(root, lock, SandboxTimeouts.defaults(), reported::add, TestHostTools.SUDO);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy("linux-close", _ -> {});
    StubProcess payload = new StubProcess();
    payload.alive = false;
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(payload, NoNamespace.end(), TestReservations.unbudgeted(proxy),
        Optional.empty(), session, Optional.empty(), OuterWatch.of(new ChildlessView()));
    try {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      Throwable failure = catchThrowable(process::close);
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isEqualTo(interrupted);
      assertThat(failure)
          .isNull();
      assertThat(reported)
          .anyMatch(line -> line.contains("forbids PrivilegedProcesses starting sudo"));
      assertThat(root)
          .exists();
      try (BwrapSessionLock reacquired = BwrapSessionLock.tryAcquire(root)
          .orElseThrow()) {
        assertThat(reacquired)
            .isNotNull();
      }
    } finally {
      Thread.interrupted();
      lock.close();
    }
  }
}
