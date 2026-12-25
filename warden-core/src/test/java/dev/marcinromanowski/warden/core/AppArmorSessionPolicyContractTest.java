package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AppArmorSessionPolicyContractTest {

  @Test
  void acceptsOnlyTheCanonicalSpellingOfTheSessionsDirectory(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path sessions = Files.createDirectory(tempDir.resolve("sessions"));
    Path real = Files.createDirectory(tempDir.resolve("volume"));
    Files.createSymbolicLink(tempDir.resolve("link"), real);
    Files.createDirectory(tempDir.resolve("mid"));

    assertThat(AppArmorSessionPolicy.spelledAsTheKernelResolvesIt(sessions))
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"link", "./sessions", "mid/../sessions", "link/../sessions"})
  void refusesEverySpellingTheKernelDoesNotNameTheseFilesBy(
      String spelling,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Files.createDirectory(tempDir.resolve("sessions"));
    Path real = Files.createDirectory(tempDir.resolve("volume"));
    Files.createSymbolicLink(tempDir.resolve("link"), real);
    Files.createDirectory(tempDir.resolve("mid"));

    assertThat(AppArmorSessionPolicy.spelledAsTheKernelResolvesIt(tempDir.resolve(spelling)))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("is not the name the kernel gives these files")
        );
  }

  @Test
  void refusesTheHelperThisUserOwns(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = Files.createFile(tempDir.resolve("helper"));

    assertThat(AppArmorSessionPolicy.rootOwnedAndOnlyRootWritable(helper))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("not owned by root")
        );
  }

  @Test
  void refusesTheHelperAnOlderReleaseInstalled(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = Files.writeString(tempDir.resolve("helper"), "#!/bin/sh\n# no contract line\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.empty(), "predates the contract"));
  }

  @Test
  void refusesTheHelperDeclaringSomeOtherContractThanThisRelease(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = Files.writeString(
        tempDir.resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 99\n"
    );

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.of(99), "declares contract 99"));
  }

  @Test
  void rejectsTheContractThatStackedTheCallersProfileOverWardensOwnPlumbing(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = Files.writeString(
        tempDir.resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 2\n"
    );

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.of(2), "declares contract 2"));
  }

  @Test
  void rejectsTheContractThatUnloadedWithoutAskingWhetherTheSessionStillRuns(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 4\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.of(4), "declares contract 4",
            "for contract [7]"));
  }

  @Test
  void rejectsTheContractThatLoadedTheDeniesInsideTheProfileOfTheGrants(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 5\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.of(5), "declares contract 5",
            "for contract [7]"));
  }

  @Test
  void rejectsTheContractThatTookTheGrantsBeforeTheDenies(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 6\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.of(6), "declares contract 6",
            "for contract [7]"));
  }

  @Test
  void acceptsTheHelperTheInstallScriptOfThisReleaseWrites(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), GeneratedPolicyHelper.rendered(GeneratedPolicyHelper.installScript(), Map.of("SESSIONS_DIRECTORY", "/s",
        "POLICY_DIRECTORY", "/p", "HELPER_PATH", "/h", "PARSER", "/a", "LOADED_PROFILES", "/l", "SYSTEMD_RUN", "", "DAEMON_UID", "1",
        "DAEMON_GID", "1"), Map.of()));

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .isEmpty();
  }

  @Test
  void helperWhoseContractIsNoNumberIsOfAnotherContractWithoutOne(@TempDir Path tempDir) throws IOException {
    Path helper = Files.writeString(tempDir.resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 7-beta\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertOtherContract(problem, helper, OptionalInt.empty(), "declares contract 7-beta"));
  }

  @Test
  void helperThatCannotBeReadIsAltered(@TempDir Path tempDir) {
    Path helper = tempDir.resolve("absent");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertThat(problem.reason())
            .isEqualTo(SandboxHostNotReadyReason.INSTALLATION_ALTERED));
  }

  @Test
  void otherContractIsThrownWithBothNumbersAndEveryOtherReasonWithNone() {
    Path helper = AppArmorSessionPolicy.POLICY_HELPER;

    SandboxHostNotReadyException older = AppArmorSessionPolicy.notReady(new SetupProblem(SandboxHostNotReadyReason.OTHER_CONTRACT,
        helper, "declares contract 6", OptionalInt.of(6)));
    SandboxHostNotReadyException missing = AppArmorSessionPolicy.notReady(new SetupProblem(SandboxHostNotReadyReason.NOT_INSTALLED,
        helper, helper + " is missing"));

    assertThat(List.of(older.installedContract(), older.requiredContract()))
        .containsExactly(OptionalInt.of(6), OptionalInt.of(7));
    assertThat(older.reason())
        .isEqualTo(SandboxHostNotReadyReason.OTHER_CONTRACT);
    assertThat(List.of(missing.installedContract(), missing.requiredContract()))
        .containsOnly(OptionalInt.empty());
    assertThat(missing)
        .hasMessageStartingWith("Linux sandboxing requires a one-time install step")
        .hasMessageEndingWith("Problem: " + helper + " is missing.");
  }

  @Test
  void contractOfNewerWardenAsksForAnUpdateOfTheProgramAndNotForTheInstallStep(@TempDir Path tempDir) throws IOException {
    Path helper = Files.writeString(tempDir.resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 8\n");

    SandboxHostNotReadyException newer = AppArmorSessionPolicy.notReady(AppArmorSessionPolicy.contractMismatch(helper)
        .orElseThrow());

    assertThat(List.of(newer.installedContract(), newer.requiredContract()))
        .containsExactly(OptionalInt.of(8), OptionalInt.of(7));
    assertThat(newer)
        .hasMessageStartingWith("A newer warden set this machine up. Update this program")
        .hasMessageContaining("do not run the install step")
        .hasMessageNotContaining("Re-run");
  }

  @Test
  void readOfTheHelperThatFailedForAnotherCauseThanMissingFileOrPermissionStaysPlain(@TempDir Path tempDir) {
    Throwable thrown = catchThrowable(() -> AppArmorSessionPolicy.contractMismatch(tempDir));

    assertThat(thrown)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("could not read " + tempDir)
        .hasCauseInstanceOf(IOException.class);
  }

  private static void assertOtherContract(SetupProblem problem, Path helper, OptionalInt installed, String... parts) {
    assertThat(problem.reason())
        .isEqualTo(SandboxHostNotReadyReason.OTHER_CONTRACT);
    assertThat(problem.path())
        .isEqualTo(helper);
    assertThat(problem.installedContract())
        .isEqualTo(installed);
    assertThat(problem.what())
        .contains(parts);
  }
}
