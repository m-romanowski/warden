package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionCredentialChangeEnforcementTest {
  private static final int LAUNCHD = LaunchdListedFirst.LAUNCHD;

  @TempDir
  private Path temporary;

  @Test
  void launchdIsReadWithoutTheSameUserCheckUnderItsOwnEffectiveUidWhileAnOwnChildIsReadInFull() throws Exception {
    assertThat(effectiveUid(LAUNCHD))
        .isZero();
    MacOsNativeProcessAccess kernel = (MacOsNativeProcessAccess) MacOsNativeProcessAccess.open();
    Process child = TestProcesses.start(List.of("/bin/sleep", "60"));
    try {
      int pid = Math.toIntExact(child.pid());
      MacOsProcessRead own = kernel.read(pid);
      assertThat(own.sameUserRefused())
          .isFalse();
      assertThat(own.identity()
          .uid())
          .isEqualTo(effectiveUid(pid));
      assertThat(kernel.readWithoutSameUserCheck(pid, "own child").identity())
          .isEqualTo(own.identity());

      MacOsProcessRead launchd = kernel.read(LAUNCHD);

      assertThat(launchd.refusal())
          .isEqualTo("Cannot read macOS process identity pid=1 bytes=0 errno=1");
      assertThat(launchd.sameUserRefused())
          .isTrue();
      assertThat(launchd.identity())
          .satisfies(identity -> {
            assertThat(identity.pid())
                .isEqualTo(LAUNCHD);
            assertThat(identity.uid())
                .isZero();
            assertThat(identity.zombie())
                .isFalse();
            assertThat(Long.compareUnsigned(identity.uniqueId(), 0))
                .isPositive();
            assertThat(Long.compareUnsigned(identity.uniqueId(), own.identity()
                .uniqueId()))
                .isNegative();
          });
      assertThatThrownBy(() -> kernel.identity(LAUNCHD))
          .hasMessage("Cannot read macOS process identity pid=1 bytes=0 errno=1");
    } finally {
      child.destroyForcibly();
      child.waitFor();
    }
  }

  @Test
  void cleanupScanThatListsLaunchdAheadOfTheSessionStillKillsTheSessionRoot() throws Exception {
    assertThat(effectiveUid(LAUNCHD))
        .isZero();
    AtomicReference<Path> directory = new AtomicReference<>();
    Path privateTemporary = Files.createDirectory(temporary.resolve("own-temporary"));
    var launcher = MacOsLaunchers.of(_ -> {}, privateTemporary, UnaryOperator.identity(),
        (command, output, timeout) -> {
          directory.set(output);
          MacOsOwnershipFixtures.keep(command, temporary.resolve(MacOsOwnershipFixtures.PROFILE));
          SeatbeltProfileValidator.verify(command, output, timeout);
        }, OsSandboxedProcessLauncher::startProcess, new MacOsDirectoryAcl());
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    try (var process = launcher.launch(SandboxLaunchRequest.command("/bin/cat")
        .sandboxRoot(temporary)
        .logFile(temporary.resolve("payload.log")
            .toFile())
        .build())) {
      MacOsProcessSnapshot root = kernel.identity(Math.toIntExact(process.pid()));
      var listing = new LaunchdListedFirst(kernel);

      MacOsSessionReapResult result = new MacOsSessionReaper(listing,
          new MacOsSessionRoot(root.pid(), root.uid(), root.uniqueId(), kernel.bootSession()),
          MacOsOwnershipFixtures.signature(temporary.resolve(MacOsOwnershipFixtures.PROFILE), directory.get()),
          Duration.ofSeconds(3))
          .run();

      assertThat(listing.launchdReads)
          .isPositive();
      assertThat(result.killed())
          .isPositive();
      assertThat(process.waitFor(Duration.ofSeconds(5)))
          .isTrue();
      assertThat(MacOsSessionCloseMain.gone(kernel, root))
          .isTrue();
    }
  }

  private static int effectiveUid(int pid) throws IOException {
    return Integer.parseInt(TestProcesses.run(List.of("/bin/ps", "-o", "uid=", "-p", Integer.toString(pid)))
        .output()
        .strip());
  }
}
