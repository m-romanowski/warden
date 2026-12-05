package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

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
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("reachable by a group or by everyone")
        );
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
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains(policy + " is not owned by root")
        );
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

    assertThat(AppArmorSessionPolicy.missingPrerequisite(tempDir.resolve("absent"), helper, tempDir))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("missing or not writable")
        );
    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, tempDir.resolve("absent"), tempDir))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("missing or not executable")
        );
    assertThat(AppArmorSessionPolicy.missingPrerequisite(sessions, helper, tempDir))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("not owned by root")
        );
  }

  private static Path ownerOnlyHelper(Path directory, String content) throws IOException {
    Path helper = Files.writeString(directory.resolve("helper"), content);
    Files.setPosixFilePermissions(helper, PosixFilePermissions.fromString("rwx------"));
    return helper;
  }
}
