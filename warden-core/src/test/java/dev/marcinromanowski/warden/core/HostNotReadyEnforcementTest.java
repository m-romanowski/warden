package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class HostNotReadyEnforcementTest {

  private static final String ROOT_HELPER = "/usr/local/sbin/warden-row-older-policy-helper";
  private static final List<String> AS_NOBODY = List.of("/usr/bin/sudo", "-n", "-u", "nobody");

  @TempDir
  private Path scratch;

  @Test
  void loadOfUserWithoutTheGrantIsRefusedBySudoItselfAndNamedTheMissingGrant() {
    PrivilegedExit load = PrivilegedProcesses.exitThroughInterrupts(TestHostTools.SUDO,
        AppArmorSessionPolicy.loadCommand("0".repeat(32), SandboxTimeouts.defaults()), "", SandboxTimeouts.defaults(),
        HostNotReadyEnforcementTest::startedAsNobody);

    Throwable thrown = catchThrowable(() -> SudoGrant.requireLoaded(load, TestHostTools.SUDO, SandboxTimeouts.defaults(),
        HostNotReadyEnforcementTest::startedAsNobody));
    System.out.println("OBSERVED exit " + load.code() + " output " + load.output()
        .strip());

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(notReady.reason())
            .isEqualTo(SandboxHostNotReadyReason.SUDO_GRANT_MISSING))
        .hasCauseInstanceOf(SandboxEstablishmentException.class);
  }

  @Test
  void loadThatFailedWithOneForUserWithTheGrantKeepsItsOwnFailure() {
    PrivilegedExit load = new PrivilegedExit(List.of("load"), 1, "the parser failed");

    PrivilegedExit answer = PrivilegedProcesses.exitThroughInterrupts(TestHostTools.SUDO, SudoGrant.QUESTION, "",
        SandboxTimeouts.defaults(), PrivilegedProcesses::start);
    Throwable thrown = catchThrowable(() -> SudoGrant.requireLoaded(load, TestHostTools.SUDO, SandboxTimeouts.defaults(),
        PrivilegedProcesses::start));

    assertThat(answer.code())
        .isEqualTo(64);
    assertThat(thrown)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("the parser failed");
  }

  @Test
  void helperOfAnotherContractInRootsTreeIsNamedWithItsNumberWhereTheInstalledOnePasses() throws IOException {
    Path older = Files.writeString(scratch.resolve("older"), "#!/bin/sh\n# warden-policy-helper-contract: 6\n");
    Optional<SetupProblem> installed = AppArmorSessionPolicy.missingPrerequisite(BwrapSessionStore.SESSIONS_DIRECTORY,
        AppArmorSessionPolicy.POLICY_HELPER, AppArmorSessionPolicy.POLICY_DIRECTORY);
    Optional<SetupProblem> problem;
    try {
      DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/bin/install", "-m", "0755", "-o",
          "root", "-g", "root", older.toString(), ROOT_HELPER)));
      problem = AppArmorSessionPolicy.missingPrerequisite(BwrapSessionStore.SESSIONS_DIRECTORY, Path.of(ROOT_HELPER),
          AppArmorSessionPolicy.POLICY_DIRECTORY);
    } finally {
      TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/bin/rm", "-f", ROOT_HELPER));
    }

    assertThat(installed)
        .isEmpty();
    assertThat(problem)
        .hasValueSatisfying(other -> {
          assertThat(other.reason())
              .isEqualTo(SandboxHostNotReadyReason.OTHER_CONTRACT);
          assertThat(other.installedContract())
              .isEqualTo(OptionalInt.of(6));
        });
  }

  @Test
  void helperThatDoesNotExistIsNotInstalledForTheChecksOfLaunch() {
    Path absent = Path.of("/usr/local/sbin/warden-row-absent-policy-helper");

    Throwable thrown = catchThrowable(() -> LinuxHostToolChecks.check(TestHostTools.linux(), request(),
        HostToolFacts.ON_LINUX, AppArmorSessionPolicy.uidOfThisProcessOrRefuse(), absent));

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(List.of(notReady.reason(), notReady.path()))
            .containsExactly(SandboxHostNotReadyReason.NOT_INSTALLED, absent));
  }

  @Test
  void loadThroughSudoThatRefusesNamesTheMissingGrant() throws IOException {
    Path refusing = Files.writeString(scratch.resolve("sudo"), "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n");
    Files.setPosixFilePermissions(refusing, PosixFilePermissions.fromString("rwx------"));
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();

    Throwable thrown = catchThrowable(() -> AppArmorSessionPolicy.load(new SpellingExpansion(List.of(), Map.of(), Map.of()), names,
        new BwrapSessionPaths(BwrapSessionStore.SESSIONS_DIRECTORY.resolve(names.sessionId())
            .resolve("session"), false), SandboxTimeouts.defaults(), BwrapArgvGenerator.pathsThisBootstrapMountsOver(), refusing));

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(notReady.reason())
            .isEqualTo(SandboxHostNotReadyReason.SUDO_GRANT_MISSING));
  }

  private static Process startedAsNobody(List<String> command) {
    List<String> asNobody = new ArrayList<>(AS_NOBODY);
    asNobody.addAll(command);
    return PrivilegedProcesses.start(asNobody);
  }

  private SandboxLaunchRequest request() {
    return SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("out.log")
            .toFile())
        .build();
  }
}
