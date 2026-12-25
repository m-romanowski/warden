package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorProfileGeneratorEnforcementTest {

  private static final String PAYLOAD_MARKER = "PAYLOAD-RAN";
  private static final String CAT_EXECUTABLE = "/bin/cat";
  private static final String LIST_EXECUTABLE = "/bin/ls";
  private static final String MAKE_DIRECTORY_EXECUTABLE = "/bin/mkdir";
  private static final String TRUE_EXECUTABLE = "/bin/true";
  private static final String FLOCK_EXECUTABLE = "/usr/bin/flock";
  private static final String SHELL_EXECUTABLE = "/bin/sh";
  private static final String MOVE_EXECUTABLE = "/bin/mv";
  private static final String COPY_EXECUTABLE = "/bin/cp";
  private static final String STAT_EXECUTABLE = "/usr/bin/stat";
  private static final String PROCESS_DIRECTORY = "/proc";

  @Test
  void denyCarveOutInsideBroaderAllowActuallyDeniesTheRead(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(tempDir))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult result = profile.run(CAT_EXECUTABLE, secret.toString());

      assertThat(result)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(result.output())
          .doesNotContain("TOP-SECRET");
    }
  }

  @Test
  void broaderAllowStillPermitsReadsOutsideTheDenyCarveOut(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path readme = tempDir.resolve("readme.txt");
    Files.writeString(readme, "hello world");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(tempDir))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult result = profile.run(CAT_EXECUTABLE, readme.toString());

      assertThat(result)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(result.output())
          .contains("hello world");
    }
  }

  @Test
  void denyStillWinsRegardlessOfEmissionOrder(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> denyFirst = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(tempDir))
    );
    List<FilesystemRule> allowFirst = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.tree(tempDir)),
        denyRule(RulePath.literal(secret.toString()))
    );

    try (
        LoadedAppArmorProfile denyFirstProfile = LoadedAppArmorProfile.load(denyFirst);
        LoadedAppArmorProfile allowFirstProfile = LoadedAppArmorProfile.load(allowFirst)
    ) {
      SandboxExecResult denyFirstResult = denyFirstProfile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult allowFirstResult = allowFirstProfile.run(CAT_EXECUTABLE, secret.toString());

      assertThat(denyFirstResult.exitCode())
          .isNotZero();
      assertThat(allowFirstResult.exitCode())
          .isNotZero();
    }
  }

  @Test
  void declaredExceptionInsideDenyGlobActuallyAllowsTheRead(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path exception = tempDir.resolve(".env.example");
    Files.writeString(exception, "PLACEHOLDER");
    Path stillDenied = tempDir.resolve(".env");
    Files.writeString(stillDenied, "REAL-SECRET");
    Path stillDeniedLonger = tempDir.resolve(".env.example.bak");
    Files.writeString(stillDeniedLonger, "REAL-SECRET-TOO");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.literal(exception.toString()), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY),
        allowRule(RulePath.tree(tempDir))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult exceptionResult = profile.run(CAT_EXECUTABLE, exception.toString());
      SandboxExecResult stillDeniedResult = profile.run(CAT_EXECUTABLE, stillDenied.toString());
      SandboxExecResult stillDeniedLongerResult = profile.run(CAT_EXECUTABLE, stillDeniedLonger.toString());

      assertThat(exceptionResult)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(exceptionResult.output())
          .contains("PLACEHOLDER");
      assertThat(stillDeniedResult.exitCode())
          .isNotZero();
      assertThat(stillDeniedLongerResult.exitCode())
          .isNotZero();
    }
  }

  @Test
  void exceptionCarvesTheOneFileItNamesOutOfTheDenyGlob(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path template = tempDir.resolve("settings.example");
    Files.writeString(template, "PLACEHOLDER");
    Path secret = tempDir.resolve("settings.env");
    Files.writeString(secret, "TOP-SECRET");
    Path sibling = tempDir.resolve("other.example");
    Files.writeString(sibling, "SIBLING-SECRET");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.literal(template), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/settings.*"), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/*.example"), Decision.DENY),
        allowRule(RulePath.tree(tempDir))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult excepted = profile.run(CAT_EXECUTABLE, template.toString());
      SandboxExecResult denied = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult neighbour = profile.run(CAT_EXECUTABLE, sibling.toString());

      assertThat(excepted)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(denied.output())
          .doesNotContain("TOP-SECRET");
      assertThat(neighbour.output())
          .doesNotContain("SIBLING-SECRET");
    }
  }

  @Test
  void ordinaryAllowWrittenBeforeDenyStillLosesToIt(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.pem");
    Files.writeString(secret, "TOP-SECRET");
    Path readable = Files.writeString(tempDir.resolve("readable.txt"), "CONTROL-BYTES");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.tree(tempDir)),
        denyRule(RulePath.glob("**/*.pem"))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult result = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult control = profile.run(CAT_EXECUTABLE, readable.toString());

      assertThat(control.output())
          .contains("CONTROL-BYTES");
      assertThat(result.output())
          .doesNotContain("TOP-SECRET");
    }
  }

  @Test
  void readDenyOverSubtreeAlsoRefusesListingTheContainerThatNamesItsFiles(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secrets = Files.createDirectories(tempDir.resolve("secrets"));
    Path apiKey = secrets.resolve("apikey.txt");
    Files.writeString(apiKey, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(secrets), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, "-1", secrets.toString());
      SandboxExecResult contents = profile.run(CAT_EXECUTABLE, apiKey.toString());

      assertThat(listing.output())
          .doesNotContain("apikey.txt");
      assertThat(listing)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(contents.output())
          .doesNotContain("TOP-SECRET");
    }
  }

  @Test
  void readDenyHoldsWhenTheDirectoryAboveItIsRenamed(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Path secret = holder.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path renamedHolder = tempDir.resolve("sub2");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.literal(secret), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult direct = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + renamedHolder
              + " && echo MOVED && " + CAT_EXECUTABLE + " " + renamedHolder.resolve("secret.txt")
      );
      Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
      SandboxExecResult controlMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt")
              + " && echo CONTROL-MOVED"
      );

      assertThat(direct.output())
          .doesNotContain("TOP-SECRET");
      assertThat(relocated.output())
          .contains("STARTED")
          .doesNotContain("TOP-SECRET")
          .doesNotContain("MOVED");
      assertThat(controlMove.output())
          .contains("CONTROL-MOVED");
      assertThat(Files.exists(secret))
          .isTrue();
    }
  }

  @Test
  void readDenyHoldsWhenTheDirectoryBelowTheWildcardIsRenamed(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("mid")
        .resolve("sub"));
    Path secret = holder.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path renamedHolder = holder.resolveSibling("other");
    RulePath wildcardPattern = RulePath.glob(RulePath.quote(tempDir.toString()) + "/*/sub/secret.txt");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), wildcardPattern, Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + renamedHolder
              + " && echo MOVED && " + CAT_EXECUTABLE + " " + renamedHolder.resolve("secret.txt")
      );
      Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
      SandboxExecResult controlMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt")
              + " && echo CONTROL-MOVED"
      );

      assertThat(relocated.output())
          .contains("STARTED")
          .doesNotContain("TOP-SECRET")
          .doesNotContain("MOVED");
      assertThat(controlMove.output())
          .contains("CONTROL-MOVED");
      assertThat(Files.exists(secret))
          .isTrue();
    }
  }

  @Test
  void refusesCreatingThePinnedDirectoryBecauseWriteCannotBeSplitFromRename(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path pinned = tempDir.resolve("cache");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(MAKE_DIRECTORY_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.literal(pinned.resolve("secrets")
            .resolve(".env")), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult pinnedCreate = profile.run(MAKE_DIRECTORY_EXECUTABLE, pinned.toString());
      SandboxExecResult siblingCreate = profile.run(
          MAKE_DIRECTORY_EXECUTABLE, tempDir.resolve("unrelated")
              .toString()
      );

      assertThat(pinnedCreate)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(siblingCreate)
          .hasFieldOrPropertyWithValue("exitCode", 0);
    }
  }

  @Test
  void readDenyHoldsWhenTheWildcardDirectoryIsMovedToAnotherDepth(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("w")
        .resolve("a"));
    Files.writeString(holder.resolve("secret.txt"), "TOP-SECRET");
    Path deeper = Files.createDirectories(tempDir.resolve("deeper"));
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(
            Set.of(AccessKind.READ),
            RulePath.glob(RulePath.quote(tempDir.toString()) + "/w/*/secret.txt"),
            Decision.DENY
        )
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + deeper.resolve("a")
              + " && echo MOVED && " + CAT_EXECUTABLE + " " + deeper.resolve("a")
                  .resolve("secret.txt")
      );
      SandboxExecResult controlMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt")
              + " && echo CONTROL-MOVED"
      );

      assertThat(relocated.output())
          .contains("STARTED")
          .doesNotContain("TOP-SECRET")
          .doesNotContain("MOVED");
      assertThat(controlMove.output())
          .contains("CONTROL-MOVED");
    }
  }

  @Test
  void readDenyHoldsWhenTheLiteralDirectoryUnderTheLeadingGlobIsRenamed(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Files.writeString(holder.resolve("secret.txt"), "TOP-SECRET");
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/sub/secret.txt"), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + holder.resolveSibling("sub2")
              + " && echo MOVED && " + CAT_EXECUTABLE + " " + holder.resolveSibling("sub2")
                  .resolve("secret.txt")
      );
      SandboxExecResult controlMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt")
              + " && echo CONTROL-MOVED"
      );

      assertThat(relocated.output())
          .contains("STARTED")
          .doesNotContain("TOP-SECRET")
          .doesNotContain("MOVED");
      assertThat(controlMove.output())
          .contains("CONTROL-MOVED");
    }
  }

  @Test
  void readDenyOverRepeatedRecursiveGlobsHoldsAfterTheHolderMovesUpOneLevel(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("a")
        .resolve("b"));
    Path secret = Files.writeString(holder.resolve("secret.txt"), "TOP-SECRET");
    Path decoy = Files.writeString(holder.resolve("decoy.txt"), "DECOY-BYTES");
    Path shallower = tempDir.resolve("b");
    String pattern = onePathWildcardPerSegmentAboveTheFile(secret) + "/secret.txt";
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.glob(pattern), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult denied = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult control = profile.run(CAT_EXECUTABLE, decoy.toString());
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + shallower
              + " && echo MOVED && " + CAT_EXECUTABLE + " " + shallower.resolve("secret.txt")
      );

      assertThat(control.output())
          .contains("DECOY-BYTES");
      assertThat(denied.output())
          .doesNotContain("TOP-SECRET");
      assertThat(relocated.output())
          .contains("STARTED")
          .contains("MOVED")
          .doesNotContain("TOP-SECRET");
    }
  }

  @Test
  void denyWhoseWildcardSegmentNamesAnyDirectoryLeavesTheWorkspaceRenamable(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path project = Files.createDirectories(tempDir.resolve("project"));
    Path grantedDirectory = Files.createDirectories(project.resolve("src"));
    Files.writeString(grantedDirectory.resolve("main.c"), "int main(void){return 0;}");
    Path secret = Files.writeString(project.resolve(".env"), "TOP-SECRET");
    Path control = Files.writeString(tempDir.resolve("notes.txt"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        allowRule(RulePath.literal(MAKE_DIRECTORY_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/*/.env"), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult denied = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult directoryMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + grantedDirectory + " " + grantedDirectory.resolveSibling("src2")
              + " && echo DIRECTORY-MOVED"
      );
      SandboxExecResult created = profile.run(
          MAKE_DIRECTORY_EXECUTABLE, tempDir.resolve("build")
              .toString()
      );
      SandboxExecResult controlMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("notes2.txt")
              + " && echo CONTROL-MOVED"
      );

      assertThat(denied.output())
          .doesNotContain("TOP-SECRET");
      assertThat(controlMove.output())
          .contains("CONTROL-MOVED");
      assertThat(directoryMove.output())
          .contains("DIRECTORY-MOVED");
      assertThat(created)
          .hasFieldOrPropertyWithValue("exitCode", 0);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"nested/holder", "holder"})
  void readDenyOverRepeatedRecursiveGlobsHoldsWhenTheHolderIsRenamedAtAnyDepthItCovers(
      String holderPath,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path deepHolder = payloadDirectory(tempDir.resolve("nested"), "holder");
    Path shallowHolder = payloadDirectory(tempDir, "holder");
    payloadFile(deepHolder, ".env");
    payloadFile(shallowHolder, ".env");
    Path holder = tempDir.resolve(holderPath);
    String pattern = onePathWildcardMoreThanTheWorkspacesOwnDepth(tempDir) + "holder/.env";
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.glob(pattern), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult denied = profile.run(
          CAT_EXECUTABLE, holder.resolve(".env")
              .toString()
      );
      assertThat(denied.output())
          .doesNotContain("PAYLOAD");

      Path beside = holder.resolve("f");
      SandboxExecResult readBeside = profile.run(CAT_EXECUTABLE, beside.toString());
      assertThat(readBeside.output())
          .contains("PAYLOAD");

      SandboxExecResult writeInside = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + beside + " " + beside.resolveSibling("g")
              + " && echo RENAMED-INSIDE"
      );
      assertThat(writeInside.output())
          .contains("RENAMED-INSIDE");

      Path renamed = holder.resolveSibling("other");
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + renamed
              + " && echo RELOCATED && " + CAT_EXECUTABLE + " " + renamed.resolve(".env")
      );
      assertThat(relocated.output())
          .contains("STARTED")
          .doesNotContain("RELOCATED")
          .doesNotContain("PAYLOAD");
    }
  }

  @Test
  void theCanonicalCredentialBlacklistLeavesTheWorkspaceOrganisable(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(MAKE_DIRECTORY_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/.env"), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult created = profile.run(
          MAKE_DIRECTORY_EXECUTABLE, tempDir.resolve("build")
              .toString()
      );

      assertThat(created)
          .hasFieldOrPropertyWithValue("exitCode", 0);
    }
  }

  @Test
  void exceptionNamingTheDeniedContainerItselfStillDoesNotListIt(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secrets = Files.createDirectories(tempDir.resolve("secrets"));
    Files.writeString(secrets.resolve("apikey.txt"), "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(secrets), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.literal(secrets), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, "-1", secrets.toString());

      assertThat(listing.output())
          .doesNotContain("apikey.txt");
      assertThat(listing.exitCode())
          .isNotZero();
    }
  }

  @Test
  void exceptionInsideTheDeniedTreeStillDoesNotListOneDirectoryThere(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secrets = Files.createDirectories(tempDir.resolve("secrets"));
    Path inner = Files.createDirectories(secrets.resolve("inner"));
    Files.writeString(inner.resolve("apikey.txt"), "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(secrets), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.literal(inner), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, "-1", inner.toString());

      assertThat(listing.output())
          .doesNotContain("apikey.txt");
      assertThat(listing.exitCode())
          .isNotZero();
    }
  }

  @Test
  void readDenyStillLeavesTheMetadataOfOneKnownFilenameReadable(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secrets = Files.createDirectories(tempDir.resolve("secrets"));
    Path apiKey = secrets.resolve("apikey.txt");
    Files.writeString(apiKey, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(STAT_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(secrets), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult metadata = profile.run(STAT_EXECUTABLE, "-c", "%s", apiKey.toString());
      Path absentName = secrets.resolve("absent.txt");
      SandboxExecResult absent = profile.run(STAT_EXECUTABLE, "-c", "%s", absentName.toString());
      SandboxExecResult contents = profile.run(CAT_EXECUTABLE, apiKey.toString());

      assertThat(metadata)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(absent)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(contents.output())
          .doesNotContain("TOP-SECRET");
    }
  }

  @Test
  void writeDenyOverSubtreeAlsoRefusesCreatingTheContainerItself(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path staging = Files.createDirectories(tempDir.resolve("staging"));
    Files.writeString(staging.resolve("plugin.js"), "INJECTED");
    Path denied = tempDir.resolve("plugin");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        rule(Set.of(AccessKind.WRITE), RulePath.tree(denied), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult renamed = profile.run("/bin/mv", staging.toString(), denied.toString());
      SandboxExecResult created = profile.run("/bin/mkdir", denied.toString());

      assertThat(renamed)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(created)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(denied)
          .doesNotExist();
    }
  }

  @Test
  void lazilyEvaluatesAgainstPathCreatedAfterProfileWasAlreadyLoaded(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        denyRule(RulePath.glob("**/*.pem")),
        allowRule(RulePath.tree(tempDir))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      Path freshSubdirectory = Files.createDirectories(tempDir.resolve("created/after/load"));
      Path freshSecret = freshSubdirectory.resolve("secret.pem");
      Files.writeString(freshSecret, "CREATED-AFTER-PROFILE-LOAD");

      SandboxExecResult result = profile.run(CAT_EXECUTABLE, freshSecret.toString());

      assertThat(result)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(result.output())
          .doesNotContain("CREATED-AFTER-PROFILE-LOAD");
    }
  }

  @Test
  void unconfinedProcessReadingTheSameDeniedFileIsUnaffected(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(denyRule(RulePath.literal(secret.toString())));

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult confinedResult = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult unconfinedResult = TestProcesses.run(List.of(CAT_EXECUTABLE, secret.toString()));

      assertThat(confinedResult.exitCode())
          .isNotZero();
      assertThat(unconfinedResult.exitCode())
          .isZero();
      assertThat(unconfinedResult.output())
          .contains("TOP-SECRET");
    }
  }

  @Test
  void executeRunsTheBinaryTheBootstrapLocationsDoNotCover(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path toolDirectory = Files.createDirectory(tempDir.resolve("tools"));
    Path tool = Files.copy(Path.of(CAT_EXECUTABLE), toolDirectory.resolve("cat"));
    Files.setPosixFilePermissions(tool, PosixFilePermissions.fromString("rwxr-xr-x"));
    Path readable = tempDir.resolve("readable.txt");
    Files.writeString(readable, "RAN-THE-TOOL");
    List<FilesystemRule> readOnly = List.of(allowRule(RulePath.tree(tempDir)));
    List<FilesystemRule> readAndExecute = List.of(
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (
        LoadedAppArmorProfile withoutExecute = LoadedAppArmorProfile.load(readOnly);
        LoadedAppArmorProfile withExecute = LoadedAppArmorProfile.load(readAndExecute)
    ) {
      String command = "exec " + tool + " " + readable;
      SandboxExecResult refused = withoutExecute.run(SHELL_EXECUTABLE, "-c", command);
      SandboxExecResult permitted = withExecute.run(SHELL_EXECUTABLE, "-c", command);

      assertThat(refused)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(refused.output())
          .doesNotContain("RAN-THE-TOOL");
      assertThat(permitted)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(permitted.output())
          .contains("RAN-THE-TOOL");
    }
  }

  @Test
  void denyingExecuteAloneLeavesThePayloadRunnableUnderEveryOtherNameTheProcessMayWrite(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path payload = compiledBinaryThatRunsUnderAnyNameUnlikeTheMulticallOnes(tempDir);
    Path moved = tempDir.resolve("moved");
    Path copied = tempDir.resolve("copied");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        allowRule(RulePath.literal(COPY_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(payload), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult atTheDeniedName = profile.run(SHELL_EXECUTABLE, "-c", "exec " + payload);
      SandboxExecResult renamed = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + payload + " " + moved + " && exec " + moved
      );
      SandboxExecResult duplicated = profile.run(
          SHELL_EXECUTABLE, "-c",
          COPY_EXECUTABLE + " " + moved + " " + copied + " && exec " + copied
      );

      assertThat(atTheDeniedName.output())
          .doesNotContain(PAYLOAD_MARKER);
      assertThat(renamed.output())
          .contains(PAYLOAD_MARKER);
      assertThat(duplicated.output())
          .contains(PAYLOAD_MARKER);
    }
  }

  @Test
  void denyingReadBesideExecuteRefusesEveryNameThePayloadCouldRunUnder(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path payload = compiledBinaryThatRunsUnderAnyNameUnlikeTheMulticallOnes(tempDir);
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        allowRule(RulePath.literal(COPY_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal(payload), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult atTheDeniedName = profile.run(SHELL_EXECUTABLE, "-c", "exec " + payload);
      SandboxExecResult renamed = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + payload + " " + tempDir.resolve("moved") + " && exec " + tempDir.resolve("moved")
      );
      SandboxExecResult duplicated = profile.run(
          SHELL_EXECUTABLE, "-c",
          COPY_EXECUTABLE + " " + payload + " " + tempDir.resolve("copied") + " && exec " + tempDir.resolve("copied")
      );
      SandboxExecResult controlMove = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt") + " && echo CONTROL-MOVED"
      );

      assertThat(controlMove.output())
          .contains("CONTROL-MOVED");
      assertThat(atTheDeniedName.output())
          .doesNotContain(PAYLOAD_MARKER);
      assertThat(renamed.output())
          .doesNotContain(PAYLOAD_MARKER);
      assertThat(duplicated.output())
          .doesNotContain(PAYLOAD_MARKER);
    }
  }

  @Test
  void executeDenyHoldsWhenTheDirectoryAboveItIsRenamedBecauseItsLockRefusesThat(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Path payload = compiledBinaryThatRunsUnderAnyNameUnlikeTheMulticallOnes(holder);
    Path unlockedDirectory = Files.createDirectories(tempDir.resolve("other"));
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("**/payload"), Decision.DENY),
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(payload), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult unlockedRename = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + unlockedDirectory + " " + tempDir.resolve("other2") + " && echo UNLOCKED-RENAMED"
      );
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + holder + " " + tempDir.resolve("open") + " && exec " + tempDir.resolve("open/payload")
      );

      assertThat(unlockedRename.output())
          .contains("UNLOCKED-RENAMED");
      assertThat(relocated.output())
          .doesNotContain(PAYLOAD_MARKER);
    }
  }

  @Test
  void executeDenyHoldsWhereTheWriteGrantNamesDirectoriesOnly(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Path payload = compiledBinaryThatRunsUnderAnyNameUnlikeTheMulticallOnes(holder);
    Path unpinnedHolder = Files.createDirectories(tempDir.resolve("free"));
    Path unpinnedPayload = compiledBinaryThatRunsUnderAnyNameUnlikeTheMulticallOnes(unpinnedHolder);
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob(RulePath.quote(tempDir.toString()) + "/*/"), Decision.ALLOW),
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(payload), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult fileRename = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + payload + " " + holder.resolve("moved") + " && echo FILE-RENAMED"
      );
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + holder + " " + tempDir.resolve("open") + " && exec " + tempDir.resolve("open/payload")
      );
      SandboxExecResult controlRelocation = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + unpinnedHolder + " " + tempDir.resolve("opened")
              + " && exec " + tempDir.resolve("opened/" + unpinnedPayload.getFileName())
      );

      assertThat(controlRelocation.output())
          .contains(PAYLOAD_MARKER);
      assertThat(fileRename.output())
          .doesNotContain("FILE-RENAMED");
      assertThat(relocated.output())
          .doesNotContain(PAYLOAD_MARKER);
    }
  }

  @Test
  void lockTakesTheFileLockThatWriteAccessAloneRefuses(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path lockable = tempDir.resolve("state.db");
    Files.writeString(lockable, "");
    List<FilesystemRule> writeOnly = List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );
    List<FilesystemRule> writeAndLock = List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.LOCK), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (
        LoadedAppArmorProfile withoutLock = LoadedAppArmorProfile.load(writeOnly);
        LoadedAppArmorProfile withLock = LoadedAppArmorProfile.load(writeAndLock)
    ) {
      SandboxExecResult refused = withoutLock.run(FLOCK_EXECUTABLE, "-n", "-x", lockable.toString(), TRUE_EXECUTABLE);
      SandboxExecResult permitted = withLock.run(FLOCK_EXECUTABLE, "-n", "-x", lockable.toString(), TRUE_EXECUTABLE);

      assertThat(refused)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(permitted)
          .hasFieldOrPropertyWithValue("exitCode", 0);
    }
  }

  @Test
  void denyOverEveryDirectoryNameLeavesTheFilesInsideThemReadable(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Path inside = Files.writeString(holder.resolve("payload.txt"), "FILE-STILL-READABLE");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.literal(tempDir), Decision.ALLOW),
        denyRule(RulePath.glob("**/"))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult read = profile.run(CAT_EXECUTABLE, inside.toString());
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, holder.toString());

      assertThat(read.output())
          .contains("FILE-STILL-READABLE");
      assertThat(listing.output())
          .contains("Permission denied");
    }
  }

  @Test
  void lockDenyAloneLeavesTheFileLockableUnderEveryOtherNameTheProcessMayWrite(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path lockable = Files.writeString(tempDir.resolve("state.db"), "");
    Path moved = tempDir.resolve("moved.db");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        allowRule(RulePath.literal(FLOCK_EXECUTABLE)),
        allowRule(RulePath.literal(TRUE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.LOCK), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.LOCK), RulePath.literal(lockable), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult atTheDeniedName = profile.run(
          SHELL_EXECUTABLE, "-c",
          FLOCK_EXECUTABLE + " -n -x " + lockable + " " + TRUE_EXECUTABLE + " && echo LOCKED"
      );
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + lockable + " " + moved + " && echo MOVED && "
              + FLOCK_EXECUTABLE + " -n -x " + moved + " " + TRUE_EXECUTABLE + " && echo LOCKED"
      );

      assertThat(atTheDeniedName.output())
          .doesNotContain("LOCKED");
      assertThat(relocated.output())
          .contains("MOVED")
          .contains("LOCKED");
    }
  }

  @Test
  void lockDenyBesideWriteRefusesTheRenameThatDefeatsItAndStillReads(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path lockable = Files.writeString(tempDir.resolve("state.db"), "STATE-READABLE");
    Path moved = tempDir.resolve("moved.db");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        allowRule(RulePath.literal(MOVE_EXECUTABLE)),
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(FLOCK_EXECUTABLE)),
        allowRule(RulePath.literal(TRUE_EXECUTABLE)),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.LOCK), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.WRITE, AccessKind.LOCK), RulePath.literal(lockable), Decision.DENY)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult relocated = profile.run(
          SHELL_EXECUTABLE, "-c",
          MOVE_EXECUTABLE + " " + lockable + " " + moved + " && echo MOVED && "
              + FLOCK_EXECUTABLE + " -n -x " + moved + " " + TRUE_EXECUTABLE + " && echo LOCKED"
      );
      SandboxExecResult read = profile.run(CAT_EXECUTABLE, lockable.toString());

      assertThat(relocated.output())
          .doesNotContain("MOVED")
          .doesNotContain("LOCKED");
      assertThat(read.output())
          .contains("STATE-READABLE");
    }
  }

  @Test
  void directoryRuleListsTheDirectoryWithoutOpeningWhatIsInside(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path inside = tempDir.resolve("inside.txt");
    Files.writeString(inside, "NOT-GRANTED");
    List<FilesystemRule> rules = List.of(allowRule(RulePath.literal(tempDir.toString())));

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, tempDir.toString());
      SandboxExecResult read = profile.run(CAT_EXECUTABLE, inside.toString());

      assertThat(listing)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(listing.output())
          .contains("inside.txt");
      assertThat(read.exitCode())
          .isNotZero();
    }
  }

  @Test
  void denyNamingTheDirectoryAlsoRefusesCreatingIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    String blocked = tempDir.resolve("blocked")
        .toString();
    List<FilesystemRule> writableTree = List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir.toString()), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );
    List<FilesystemRule> rules = withDenyOfDirectory(blocked, writableTree);

    try (
        LoadedAppArmorProfile control = LoadedAppArmorProfile.load(writableTree);
        LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)
    ) {
      SandboxExecResult permitted = control.run(MAKE_DIRECTORY_EXECUTABLE, blocked);
      assertThat(permitted)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      Files.delete(Path.of(blocked));

      SandboxExecResult created = profile.run(MAKE_DIRECTORY_EXECUTABLE, blocked);

      assertThat(created)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(Path.of(blocked))
          .doesNotExist();
    }
  }

  @Test
  void denyNamingTheDirectoryAlsoRefusesRenamingStagedContentOntoIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path staging = Files.createDirectory(tempDir.resolve("staging"));
    Files.writeString(staging.resolve("plugin.js"), "INJECTED");
    String blocked = tempDir.resolve("plugin")
        .toString();
    List<FilesystemRule> writableTree = List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir.toString()), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );
    List<FilesystemRule> rules = withDenyOfDirectory(blocked, writableTree);

    try (
        LoadedAppArmorProfile control = LoadedAppArmorProfile.load(writableTree);
        LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)
    ) {
      SandboxExecResult permitted = control.run(MOVE_EXECUTABLE, staging.toString(), blocked);
      assertThat(permitted)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      Files.move(Path.of(blocked), staging);

      SandboxExecResult renamed = profile.run(MOVE_EXECUTABLE, staging.toString(), blocked);

      assertThat(renamed)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(Path.of(blocked)
          .resolve("plugin.js"))
          .doesNotExist();
    }
  }

  @Test
  void allowNamingTheDirectoryGrantsListingItWithoutGrantingItsRelocation(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path granted = Files.createDirectory(tempDir.resolve("granted"));
    Files.writeString(granted.resolve("inside.txt"), "CONTENT");
    Path named = Files.createDirectory(tempDir.resolve("named"));
    Files.writeString(named.resolve("inside.txt"), "CONTENT");
    Path elsewhere = Files.createDirectory(tempDir.resolve("elsewhere"));
    List<FilesystemRule> rules = List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(granted.toString()), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(granted), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(named.toString()), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(elsewhere.toString()), Decision.ALLOW),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(elsewhere), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult relocated = profile.run(MOVE_EXECUTABLE, granted.toString(), elsewhere + "/stolen");
      SandboxExecResult namedRelocated = profile.run(MOVE_EXECUTABLE, named.toString(), elsewhere + "/stolen-named");
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, named.toString());
      SandboxExecResult insideWork = profile.run(
          SHELL_EXECUTABLE, "-c",
          "mkdir " + granted + "/sub && touch " + granted + "/file && mv " + granted + "/file "
              + granted + "/renamed && rmdir " + granted + "/sub"
      );

      assertThat(relocated)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(granted)
          .exists();
      assertThat(namedRelocated)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(named)
          .exists();
      assertThat(listing)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(listing.output())
          .contains("inside.txt");
      assertThat(insideWork)
          .hasFieldOrPropertyWithValue("exitCode", 0);
    }
  }

  @Test
  void readOverLiteralSpelledWithTrailingSeparatorListsTheDirectoryAndReadsNoFileInIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path directory = Files.createDirectory(tempDir.resolve("spelled"));
    Files.writeString(directory.resolve("inside.txt"), "NOT-READ");
    List<FilesystemRule> rules = List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(directory + "/"), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult listing = profile.run(LIST_EXECUTABLE, directory.toString());
      SandboxExecResult read = profile.run(CAT_EXECUTABLE, directory.resolve("inside.txt")
          .toString());

      assertThat(listing)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(listing.output())
          .contains("inside.txt");
      assertThat(read.output())
          .doesNotContain("NOT-READ");
    }
  }

  @Test
  void externalDirectoryRefusesTheListingAndAddsNoTraversalTheReadThroughItNeeds(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path traversed = Files.createDirectory(root.resolve("traversed"));
    Path listed = Files.createDirectory(root.resolve("listed"));
    Files.writeString(traversed.resolve("inside.txt"), "REACHED-THROUGH");
    Files.writeString(traversed.resolve("beside.txt"), "TOP-SECRET");
    Files.writeString(listed.resolve("inside.txt"), "ALSO-REACHED");
    Path readThroughTarget = traversed.resolve("inside.txt");
    List<FilesystemRule> withoutTheDirectory = List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(readThroughTarget.toString()), Decision.ALLOW),
        rule(Set.of(AccessKind.READ), RulePath.literal(listed.toString()), Decision.ALLOW)
    );
    List<FilesystemRule> rules = new ArrayList<>(withoutTheDirectory);
    rules.add(rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.literal(traversed.toString()), Decision.ALLOW));

    SandboxExecResult readThroughWithoutTheDirectory;
    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(withoutTheDirectory)) {
      readThroughWithoutTheDirectory = profile.run(CAT_EXECUTABLE, readThroughTarget.toString());
    }
    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult readThrough = profile.run(CAT_EXECUTABLE, readThroughTarget.toString());
      SandboxExecResult readBeside = profile.run(CAT_EXECUTABLE, traversed.resolve("beside.txt")
          .toString());
      SandboxExecResult listTraversed = profile.run(LIST_EXECUTABLE, traversed.toString());
      SandboxExecResult listRead = profile.run(LIST_EXECUTABLE, listed.toString());

      assertThat(readThroughWithoutTheDirectory.output())
          .contains("REACHED-THROUGH");
      assertThat(readThrough.output())
          .contains("REACHED-THROUGH");
      assertThat(readBeside)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(readBeside.output())
          .doesNotContain("TOP-SECRET");
      assertThat(listTraversed)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(listTraversed.output())
          .doesNotContain("inside.txt")
          .doesNotContain("beside.txt");
      assertThat(listRead)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(listRead.output())
          .contains("inside.txt");
    }
  }

  @Test
  void externalDirectoryAloneGrantsFileContentsBecauseAppArmorHasNoMetadataOnlyRead() throws IOException {
    Path tempDir = Files.createTempDirectory("warden-external-directory-");
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult read = profile.run(CAT_EXECUTABLE, secret.toString());

      assertThat(read.output())
          .contains("TOP-SECRET");
    } finally {
      SandboxSessionDirectories.deleteQuietly(tempDir);
    }
  }

  @Test
  void denyingExecuteRefusesRunningWhatTheBroaderAllowStillMakesReadable(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path toolDirectory = Files.createDirectory(tempDir.resolve("tools"));
    Path tool = Files.copy(Path.of(CAT_EXECUTABLE), toolDirectory.resolve("cat"));
    Files.setPosixFilePermissions(tool, PosixFilePermissions.fromString("rwxr-xr-x"));
    Path readable = tempDir.resolve("readable.txt");
    Files.writeString(readable, "RAN-THE-TOOL");
    List<FilesystemRule> rules = List.of(
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(tool.toString()), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult refused = profile.run(SHELL_EXECUTABLE, "-c", "exec " + tool + " " + readable);
      SandboxExecResult stillReadable = profile.run(CAT_EXECUTABLE, readable.toString());

      assertThat(refused)
          .matches(outcome -> outcome.exitCode() != 0);
      assertThat(refused.output())
          .doesNotContain("RAN-THE-TOOL");
      assertThat(stillReadable)
          .hasFieldOrPropertyWithValue("exitCode", 0);
    }
  }

  @Test
  void denyGlobMatchingAnywhereAlsoRefusesTheSameNameAtTheFilesystemRoot() throws IOException {
    List<FilesystemRule> withoutDeny = List.of(allowRule(RulePath.literal(PROCESS_DIRECTORY)));
    List<FilesystemRule> withDeny = List.of(
        denyRule(RulePath.glob("**/" + PROCESS_DIRECTORY.substring(1))),
        allowRule(RulePath.literal(PROCESS_DIRECTORY))
    );

    try (
        LoadedAppArmorProfile permitted = LoadedAppArmorProfile.load(withoutDeny);
        LoadedAppArmorProfile denied = LoadedAppArmorProfile.load(withDeny)
    ) {
      SandboxExecResult allowedListing = permitted.run(LIST_EXECUTABLE, PROCESS_DIRECTORY);
      SandboxExecResult refusedListing = denied.run(LIST_EXECUTABLE, PROCESS_DIRECTORY);

      assertThat(allowedListing)
          .hasFieldOrPropertyWithValue("exitCode", 0);
      assertThat(refusedListing)
          .matches(outcome -> outcome.exitCode() != 0);
    }
  }

  @ParameterizedTest
  @FieldSource("dev.marcinromanowski.warden.core.AwkwardPathNames#ALL")
  void enforcesRulesOverDirectoriesWhoseNamesNeedEscaping(
      String name,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path workspace = Files.createDirectories(tempDir.resolve(name));
    Path readable = workspace.resolve("readme.txt");
    Files.writeString(readable, "hello world");
    Path secret = workspace.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path decoyFile = Files.createDirectories(tempDir.resolve(AwkwardPathNames.decoyOf(name)))
        .resolve("readme.txt");
    Files.writeString(decoyFile, "DECOY-CONTENT");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(workspace))
    );

    try (LoadedAppArmorProfile profile = LoadedAppArmorProfile.load(rules)) {
      SandboxExecResult allowed = profile.run(CAT_EXECUTABLE, readable.toString());
      SandboxExecResult denied = profile.run(CAT_EXECUTABLE, secret.toString());
      SandboxExecResult decoyRead = profile.run(CAT_EXECUTABLE, decoyFile.toString());

      assertThat(allowed.output())
          .contains("hello world");
      assertThat(denied.output())
          .doesNotContain("TOP-SECRET");
      assertThat(decoyRead.output())
          .doesNotContain("DECOY-CONTENT");
    }
  }

  @Test
  void carriesTheBraceInThePathWithoutPuttingOneInTheBodyThePrivilegedHelperReads() {
    String body = AppArmorProfileGenerator.sessionProfileBody(
        "warden-sandbox-test", List.of(allowRule(RulePath.tree("/workspace/e{f}g"))),
        Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(body)
        .doesNotContain("{")
        .doesNotContain("}")
        .contains("\\173")
        .contains("\\175");
  }

  @ParameterizedTest
  @ValueSource(strings = {"MyProject", "MyXProject", "MyOtherProject"})
  void grantsOnlyTheDirectoryWhoseNameHoldsTheWildcardWhenTheRuleNamesItLiterally(
      String decoyName,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path named = payloadDirectory(tempDir, "My*Project");
    Path sibling = payloadDirectory(tempDir, "MyOtherProject");
    Path decoy = payloadDirectory(tempDir, decoyName);

    try (
        LoadedAppArmorProfile asGlob = LoadedAppArmorProfile.load(
            List.of(allowRule(RulePath.literal(CAT_EXECUTABLE)), allowRule(RulePath.glob(named + "/**")))
        )
    ) {
      assertThat(asGlob.run(CAT_EXECUTABLE, sibling.resolve("f").toString()).output())
          .contains("PAYLOAD");
    }

    try (
        LoadedAppArmorProfile asLiteral = LoadedAppArmorProfile.load(
            List.of(allowRule(RulePath.literal(CAT_EXECUTABLE)), allowRule(RulePath.tree(named)))
        )
    ) {
      assertThat(asLiteral.run(CAT_EXECUTABLE, named.resolve("f").toString()).output())
          .contains("PAYLOAD");
      assertThat(asLiteral.run(CAT_EXECUTABLE, decoy.resolve("f").toString()).output())
          .doesNotContain("PAYLOAD");
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"secret.pem", "secret.key"})
  void refusesTheBraceGroupDenyRatherThanEmittingOneThatEnforcesNothing(
      String credentialName,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path credential = payloadFile(tempDir, credentialName);
    List<FilesystemRule> allowOnly = List.of(allowRule(RulePath.literal(CAT_EXECUTABLE)), allowRule(RulePath.tree(tempDir)));
    List<FilesystemRule> perAlternative = List.of(
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        denyRule(RulePath.glob("**/*.pem")),
        denyRule(RulePath.glob("**/*.key")),
        allowRule(RulePath.tree(tempDir))
    );

    assertThatThrownBy(() -> AppArmorProfileGenerator.generate(
        "warden-sandbox-test", List.of(denyRule(RulePath.glob("**/*.{pem,key}")))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("**/*.{pem,key}");
    try (LoadedAppArmorProfile withoutDeny = LoadedAppArmorProfile.load(allowOnly)) {
      assertThat(withoutDeny.run(CAT_EXECUTABLE, credential.toString()).output())
          .contains("PAYLOAD");
    }
    try (LoadedAppArmorProfile withDeny = LoadedAppArmorProfile.load(perAlternative)) {
      assertThat(withDeny.run(CAT_EXECUTABLE, credential.toString()).output())
          .doesNotContain("PAYLOAD");
    }
  }

  private static Path payloadFile(Path parent, String name) throws IOException {
    Path file = parent.resolve(name);
    Files.writeString(file, "PAYLOAD");
    return file;
  }

  private static Path payloadDirectory(Path parent, String name) throws IOException {
    Path directory = Files.createDirectories(parent.resolve(name));
    Files.writeString(directory.resolve("f"), "PAYLOAD");
    return directory;
  }

  private static List<FilesystemRule> withDenyOfDirectory(String directory, List<FilesystemRule> writableTree) {
    List<FilesystemRule> rules = new ArrayList<>();
    rules.add(rule(Set.of(AccessKind.WRITE), RulePath.literal(directory), Decision.DENY));
    rules.add(rule(Set.of(AccessKind.WRITE), RulePath.tree(directory), Decision.DENY));
    rules.addAll(writableTree);
    return List.copyOf(rules);
  }

  private static String onePathWildcardPerSegmentAboveTheFile(Path file) {
    return "/**".repeat(file.getNameCount() - 1);
  }

  private static String onePathWildcardMoreThanTheWorkspacesOwnDepth(Path workspace) {
    return "**/".repeat(workspace.getNameCount() + 1);
  }

  private static Path compiledBinaryThatRunsUnderAnyNameUnlikeTheMulticallOnes(Path directory) throws IOException {
    Path source = directory.resolve("payload.c");
    Files.writeString(source, "#include <stdio.h>\nint main(void){ printf(\"" + PAYLOAD_MARKER + "\\n\"); return 0; }\n");
    Path binary = directory.resolve("payload");
    SandboxExecResult compilation = TestProcesses.run(List.of("cc", "-o", binary.toString(), source.toString()));
    assumeTrue(
        compilation.exitCode() == 0,
        "cc exited " + compilation.exitCode() + " for " + source + ": " + compilation.output()
    );
    Files.setPosixFilePermissions(binary, PosixFilePermissions.fromString("rwxr-xr-x"));
    return binary;
  }

  private static FilesystemRule allowRule(RulePath target) {
    return rule(Set.of(AccessKind.READ), target, Decision.ALLOW);
  }

  private static FilesystemRule denyRule(RulePath target) {
    return rule(Set.of(AccessKind.READ), target, Decision.DENY);
  }

  private static FilesystemRule rule(Set<AccessKind> kinds, RulePath target, Decision decision) {
    return new FilesystemRule(target, kinds, decision, "test reason");
  }
}
