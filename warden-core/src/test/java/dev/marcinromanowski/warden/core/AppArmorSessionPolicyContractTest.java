package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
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
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("predates the contract")
        );
  }

  @Test
  void refusesTheHelperDeclaringSomeOtherContractThanThisRelease(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = Files.writeString(
        tempDir.resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 99\n"
    );

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("declares contract 99")
        );
  }

  @Test
  void rejectsTheContractThatStackedTheCallersProfileOverWardensOwnPlumbing(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = Files.writeString(
        tempDir.resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 2\n"
    );

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("declares contract 2")
        );
  }

  @Test
  void rejectsTheContractThatUnloadedWithoutAskingWhetherTheSessionStillRuns(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 4\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("declares contract 4", "for contract [7]")
        );
  }

  @Test
  void rejectsTheContractThatLoadedTheDeniesInsideTheProfileOfTheGrants(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 5\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("declares contract 5", "for contract [7]")
        );
  }

  @Test
  void rejectsTheContractThatTookTheGrantsBeforeTheDenies(@TempDir Path tempDirParameter) throws IOException {
    Path helper = Files.writeString(tempDirParameter.toRealPath()
        .resolve("helper"), "#!/bin/sh\n# warden-policy-helper-contract: 6\n");

    assertThat(AppArmorSessionPolicy.contractMismatch(helper))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("declares contract 6", "for contract [7]")
        );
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
}
