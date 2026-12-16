package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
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
  private static final int SET_USER_ID = 04000;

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

      MacOsReapOutcome outcome = new MacOsSessionReaper(listing,
          new MacOsSessionRoot(root.pid(), root.uid(), root.uniqueId(), kernel.bootSession()),
          MacOsOwnershipFixtures.signature(temporary.resolve(MacOsOwnershipFixtures.PROFILE), directory.get()),
          Duration.ofSeconds(3))
          .run();

      assertThat(listing.launchdReads)
          .isPositive();
      assertThat(outcome)
          .isInstanceOfSatisfying(ReapEnded.class, ended -> assertThat(ended.counts()
              .killed())
              .isPositive());
      assertThat(process.waitFor(Duration.ofSeconds(5)))
          .isTrue();
      assertThat(MacOsSessionCloseMain.gone(kernel, root))
          .isTrue();
    }
  }

  @Test
  void heldSetuidProgramIsReadWithoutTheSameUserCheckUnderItsOwnEffectiveUidAndIsNoMember() throws Exception {
    int launcherPid = Math.toIntExact(ProcessHandle.current()
        .pid());
    int launcherUid = effectiveUid(launcherPid);
    assertThat(launcherUid)
        .isNotZero();
    MacOsNativeProcessAccess kernel = (MacOsNativeProcessAccess) MacOsNativeProcessAccess.open();
    MacOsProcessSnapshot launcher = kernel.identity(launcherPid);
    Process top = TestProcesses.start(List.of("/usr/bin/top", "-l", "0", "-s", "5"));
    try {
      int pid = Math.toIntExact(top.pid());
      assertThat(List.of(effectiveUid(pid), userId("ruid=", pid)))
          .containsExactly(0, launcherUid);

      MacOsProcessRead read = kernel.read(pid);
      MacOsSessionObservation observation = new MacOsSessionMembership(kernel,
          new MacOsSessionRoot(launcher.pid(), launcher.uid(), launcher.uniqueId(), kernel.bootSession()),
          MacOsSessionMembershipTest.SIGNATURE)
          .observe(pid);

      assertThat(read.sameUserRefused())
          .isTrue();
      assertThat(read.identity()
          .uid())
          .isZero();
      assertThat(observation.match())
          .isEqualTo(MacOsSessionMatch.NONE);
    } finally {
      top.destroyForcibly();
      top.waitFor();
    }
  }

  @Test
  void payloadUnderTheSessionProfileIsRefusedTheExecOfaSetuidProgramWhileItsCopyWithoutTheBitRuns() throws Exception {
    Path root = temporary.toRealPath();
    Path setuid = Path.of("/bin/ps");
    Path copy = Files.copy(setuid, root.resolve("ps-copy"));
    Files.setPosixFilePermissions(copy, PosixFilePermissions.fromString("rwxr-xr-x"));
    assertThat(List.of((Integer) Files.getAttribute(setuid, "unix:uid"), (Integer) Files.getAttribute(setuid, "unix:mode") & SET_USER_ID,
        (Integer) Files.getAttribute(copy, "unix:mode") & SET_USER_ID))
        .containsExactly(0, SET_USER_ID, 0);
    String script =
        """
        /bin/ps -o uid= -p $$ > "$R/setuid" 2>&1; echo "status=$?" >> "$R/setuid"
        "$R/ps-copy" -o uid= -p $$ > "$R/copy" 2>&1; echo "status=$?" >> "$R/copy"
        """;

    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.macOs())
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", script)
            .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(root.resolve("payload.log")
                .toFile())
            .environment("R", root.toString())
            .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE,
                AccessKind.EXECUTE))
            .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ))
            .build())) {
      assertThat(process.waitFor(Duration.ofSeconds(60)))
          .isTrue();
    }

    String launcherUid = Integer.toString(effectiveUid(Math.toIntExact(ProcessHandle.current()
        .pid())));
    assertThat(recorded(root.resolve("copy")))
        .containsExactly(launcherUid, "status=0");
    assertThat(recorded(root.resolve("setuid")))
        .endsWith("status=126")
        .doesNotContain("0", launcherUid);
  }

  private static List<String> recorded(Path file) throws IOException {
    return Files.readAllLines(file)
        .stream()
        .map(String::strip)
        .toList();
  }

  private static int effectiveUid(int pid) throws IOException {
    return userId("uid=", pid);
  }

  private static int userId(String keyword, int pid) throws IOException {
    return Integer.parseInt(TestProcesses.run(List.of("/bin/ps", "-o", keyword, "-p", Integer.toString(pid)))
        .output()
        .strip());
  }
}
