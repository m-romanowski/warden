package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
class AppArmorSessionPolicyPrerequisiteTest {

  @Test
  void refusesToLaunchWhereAnyoneButTheOwnerCanReachTheSessionDirectory(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path sessions = Files.createDirectory(
        tempDir.resolve("sessions"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    );

    assertThat(AppArmorSessionPolicy.reachableOnlyByItsOwner(sessions))
        .isEmpty();

    Files.setPosixFilePermissions(sessions, PosixFilePermissions.fromString("rwxr-x---"));

    assertThat(AppArmorSessionPolicy.reachableOnlyByItsOwner(sessions))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("reachable by a group or by everyone")
        );
    Path helper = ownerOnlyHelper(tempDir, "#!/bin/sh\n");

    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, helper, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLATION_ALTERED, sessions,
            "reachable by a group or by everyone"));
  }

  @Test
  void refusesTheSessionsDirectoryOwnedBySomebodyElse(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path foreign = Path.of("/");

    assertThat(AppArmorSessionPolicy.reachableOnlyByItsOwner(foreign))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("is owned by uid 0 and warden runs as uid")
        );
  }

  @Test
  void reportsTheProblemWhenThePermissionsCannotBeReadAtAll(@TempDir Path tempDir) {
    assertThat(AppArmorSessionPolicy.reachableOnlyByItsOwner(tempDir.resolve("absent")))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("could not read the ownership and permissions behind")
        );
  }

  @Test
  void refusesToLaunchWhereAnyoneButRootCanWriteThePolicyDirectory(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path sessions = Files.createDirectory(
        tempDir.resolve("sessions"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    );
    Path policy = Files.createDirectory(tempDir.resolve("policy"));

    assertThat(AppArmorSessionPolicy.missingPrerequisite(
        sessions, AppArmorSessionPolicy.POLICY_HELPER, policy
    ))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLATION_ALTERED, policy,
            policy + " is not owned by root"));
  }

  @Test
  void readsTheProcessOwnUidRatherThanOnePropertyAnyCallerCanSet(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path mine = Files.createDirectory(
        tempDir.resolve("mine"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    );
    String realName = System.getProperty("user.name");
    try {
      System.setProperty("user.name", "somebody-else-entirely");

      assertThat(AppArmorSessionPolicy.reachableOnlyByItsOwner(mine))
          .isEmpty();
    } finally {
      System.setProperty("user.name", realName);
    }
  }

  @Test
  void reportsEveryPrerequisiteInTurnSoTheGateCannotBeUnwired(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path sessions = Files.createDirectory(
        tempDir.resolve("sessions"), PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rwx------")
        )
    );
    Path helper = ownerOnlyHelper(tempDir, "#!/bin/sh\n# warden-policy-helper-contract: 2\n");

    Path absent = tempDir.resolve("absent");

    assertThat(AppArmorSessionPolicy.missingPrerequisite(absent, helper, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.NOT_INSTALLED, absent, "is missing"));
    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, absent, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.NOT_INSTALLED, absent, "is missing"));
    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, helper, absent))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.NOT_INSTALLED, absent, "is missing"));
    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, helper, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLATION_ALTERED, helper,
            "not owned by root"));
  }

  @Test
  void sessionStoreOfAnotherUserIsInstalledForThatUser(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path helper = ownerOnlyHelper(tempDir, "#!/bin/sh\n");
    Path foreign = Path.of("/");

    assertThat(AppArmorSessionPolicy.missingPrerequisite(foreign, helper, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLED_FOR_ANOTHER_USER, foreign,
            "is owned by uid 0 and warden runs as uid"));
  }

  @Test
  void storeThatIsNoDirectoryOrThisUserCannotWriteAndHelperThatIsNotExecutableAreAltered(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    final Path file = ownerOnlyHelper(tempDir, "#!/bin/sh\n");
    final Path sessions = Files.createDirectory(tempDir.resolve("sessions"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    Path plain = Files.writeString(tempDir.resolve("plain"), "#!/bin/sh\n");
    Files.setPosixFilePermissions(plain, PosixFilePermissions.fromString("rw-------"));
    Path readOnly = Files.createDirectory(tempDir.resolve("read-only"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("r-x------")));

    assertThat(AppArmorSessionPolicy.missingPrerequisite(file, file, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLATION_ALTERED, file,
            "is not a directory this user can write"));
    assertThat(AppArmorSessionPolicy.missingPrerequisite(readOnly, file, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLATION_ALTERED, readOnly,
            "is not a directory this user can write"));
    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, plain, tempDir))
        .hasValueSatisfying(problem -> assertProblem(problem, SandboxHostNotReadyReason.INSTALLATION_ALTERED, plain,
            "is not executable"));
  }

  private static void assertProblem(SetupProblem problem, SandboxHostNotReadyReason reason, Path path, String part) {
    assertThat(problem.reason())
        .isEqualTo(reason);
    assertThat(problem.path())
        .isEqualTo(path);
    assertThat(problem.what())
        .contains(part);
  }

  private static Path ownerOnlyHelper(Path directory, String content) throws IOException {
    Path helper = Files.writeString(directory.resolve("helper"), content);
    Files.setPosixFilePermissions(helper, PosixFilePermissions.fromString("rwx------"));
    return helper;
  }
}
