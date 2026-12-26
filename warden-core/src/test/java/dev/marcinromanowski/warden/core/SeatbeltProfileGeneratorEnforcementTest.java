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
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltProfileGeneratorEnforcementTest {

  private static final int PROXY_PORT = 18080;
  private static final String CAT_EXECUTABLE = "/bin/cat";
  private static final String LIST_EXECUTABLE = "/bin/ls";
  private static final String BYTE_COUNT_EXECUTABLE = "/usr/bin/wc";
  private static final String TLS_ROOT_STORE = "/private/etc/ssl/cert.pem";
  private static final String SYMLINKED_TLS_ROOT_STORE = "/etc/ssl/cert.pem";
  private static final String SYMLINKED_SYSTEM_CONFIGURATION = "/etc";
  private static final String STAT_EXECUTABLE = "/usr/bin/stat";
  private static final String RESOLVE_EXECUTABLE = "/bin/realpath";
  private static final String SHELL_EXECUTABLE = "/bin/sh";
  private static final String MOVE_EXECUTABLE = "/bin/mv";
  private static final String MAKE_DIRECTORY_EXECUTABLE = "/bin/mkdir";
  private static final String COPY_EXECUTABLE = "/bin/cp";
  private static final String TLS_CLIENT_EXECUTABLE = "/usr/bin/curl";
  private static final int CA_BUNDLE_UNREADABLE_EXIT_CODE_REPORTED_BEFORE_ANY_HANDSHAKE = 77;
  private static final int TLS_HANDSHAKE_STARTED_EXIT_CODE = 35;
  private static final String DEVICE_DIRECTORY = "/dev";
  private static final String DEVICE_WHOSE_OWN_MODE_REFUSES_NOBODY = "/dev/autofs_nowait";
  private static final String BLOCK_DEVICE = "/dev/disk0";
  private static final Duration WAIT_TIMEOUT = Duration.ofSeconds(10);
  private static final String TERMINAL_PROBE_SOURCE =
      """
      #include <stdio.h>
      #include <string.h>
      #include <termios.h>
      #include <unistd.h>
      #include <fcntl.h>
      #include <sys/ioctl.h>

      static const char *outcome(int result) {
        return result == 0 ? "granted" : "refused";
      }

      int main(void) {
        struct termios saved;
        struct termios raw;
        int discipline = 0;
        char keystroke = 'X';
        char *name;
        if (tcgetattr(0, &saved) != 0) {
          printf("terminalStateUnreadable\\n");
          return 1;
        }
        raw = saved;
        cfmakeraw(&raw);
        printf("rawMode=%s\\n", outcome(tcsetattr(0, TCSANOW, &raw)));
        tcsetattr(0, TCSANOW, &saved);
        printf("lineDiscipline=%s\\n", outcome(ioctl(0, TIOCGETD, &discipline)));
        printf("keystrokeInjection=%s\\n", outcome(ioctl(0, TIOCSTI, &keystroke)));
        name = ttyname(0);
        printf("terminalName=%s\\n", name == NULL ? "none" : name);
        if (name != NULL) {
          int reopened = open(name, O_RDWR);
          printf("terminalReopen=%s\\n", reopened < 0 ? "refused" : "granted");
          if (reopened >= 0) {
            close(reopened);
          }
        }
        return 0;
      }
      """;
  private static final String SYMLINK_ENTRY_PROBE_SOURCE =
      """
      #include <stdio.h>
      #include <errno.h>
      #include <fcntl.h>
      #include <unistd.h>
      #include <sys/xattr.h>

      static const char *outcome(int refused) {
        return refused ? "refused" : "granted";
      }

      int main(int argc, char **argv) {
        const char *path = argc > 1 ? argv[1] : "/etc";
        char buffer[1024];
        int descriptor;

        errno = 0;
        printf("readlink=%s\\n", outcome(readlink(path, buffer, sizeof(buffer)) < 0));

        errno = 0;
        descriptor = open(path, O_RDONLY | O_SYMLINK);
        printf("openLink=%s\\n", outcome(descriptor < 0));
        if (descriptor >= 0) {
          close(descriptor);
        }

        errno = 0;
        getxattr(path, "com.apple.FinderInfo", buffer, sizeof(buffer), 0, XATTR_NOFOLLOW);
        printf("linkAttributes=%s\\n", outcome(errno == EPERM));

        errno = 0;
        descriptor = open(path, O_RDONLY);
        printf("openDirectory=%s\\n", outcome(descriptor < 0));
        if (descriptor >= 0) {
          close(descriptor);
        }
        return 0;
      }
      """;
  private static final String DESCRIPTOR_IOCTL_PROBE_SOURCE =
      """
      #include <stdio.h>
      #include <errno.h>
      #include <sys/disk.h>
      #include <sys/ioctl.h>

      int main(void) {
        uint32_t blockSize = 0;
        errno = 0;
        ioctl(0, DKIOCGETBLOCKSIZE, &blockSize);
        printf("inherited=%s\\n", errno == EPERM ? "EPERM" : "answered-by-the-kernel");
        return 0;
      }
      """;

  @Test
  void writeDenyOverSubtreeAlsoRefusesCreatingTheContainerItself(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path staging = Files.createDirectories(tempDir.resolve("staging"));
    Files.writeString(staging.resolve("plugin.js"), "INJECTED");
    Path denied = tempDir.resolve("plugin");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal("/bin/mv")),
        allowRule(RulePath.literal("/bin/mkdir")),
        rule(Set.of(AccessKind.WRITE), RulePath.tree(denied), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    SandboxExecResult renamed = runSandboxed(tempDir, rules, "/bin/mv", staging.toString(), denied.toString());
    SandboxExecResult created = runSandboxed(tempDir, rules, "/bin/mkdir", denied.toString());

    assertThat(renamed)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(created)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(denied)
        .doesNotExist();
  }

  @Test
  void denyCarveOutInsideBroaderAllowActuallyDeniesTheRead(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(tempDir))
    );

    SandboxExecResult result = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());

    assertThat(result)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(result.output())
        .doesNotContain("TOP-SECRET");
  }

  @Test
  void broaderAllowStillPermitsReadsOutsideTheDenyCarveOut(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path readme = tempDir.resolve("readme.txt");
    Files.writeString(readme, "hello world");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(tempDir))
    );

    SandboxExecResult result = runSandboxed(tempDir, rules, CAT_EXECUTABLE, readme.toString());

    assertThat(result)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(result.output())
        .contains("hello world");
  }

  @Test
  void declaredExceptionInsideDenyGlobActuallyAllowsTheRead(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path envExample = tempDir.resolve(".env.example");
    Files.writeString(envExample, "PLACEHOLDER");
    Path envReal = tempDir.resolve(".env");
    Files.writeString(envReal, "REAL-SECRET");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        rule(Set.of(AccessKind.READ), RulePath.literal(envExample.toString()), Decision.ALLOW_EXCEPTION),
        denyRule(RulePath.glob(RulePath.quote(tempDir.toString()) + "/.env*"))
    );

    SandboxExecResult exampleResult = runSandboxed(tempDir, rules, CAT_EXECUTABLE, envExample.toString());
    SandboxExecResult realResult = runSandboxed(tempDir, rules, CAT_EXECUTABLE, envReal.toString());

    assertThat(exampleResult)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(exampleResult.output())
        .contains("PLACEHOLDER");
    assertThat(realResult)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(realResult.output())
        .doesNotContain("REAL-SECRET");
  }

  @Test
  void ordinaryAllowLosesToTheDenyItOverlapsWhicheverOrderTheTwoAreListedIn(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.pem");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> allowFirst = List.of(
        allowCatExecutable(),
        allowRule(RulePath.tree(tempDir)),
        denyRule(RulePath.glob("**/*.pem"))
    );
    List<FilesystemRule> denyFirst = List.of(
        allowCatExecutable(),
        denyRule(RulePath.glob("**/*.pem")),
        allowRule(RulePath.tree(tempDir))
    );

    Path readable = Files.writeString(tempDir.resolve("readable.txt"), "CONTROL-BYTES");
    SandboxExecResult allowFirstResult = runSandboxed(tempDir, allowFirst, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult denyFirstResult = runSandboxed(tempDir, denyFirst, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult control = runSandboxed(tempDir, allowFirst, CAT_EXECUTABLE, readable.toString());
    SandboxExecResult metadata = runSandboxed(
        tempDir, allowFirst, STAT_EXECUTABLE, "-f", "%z", secret.toString()
    );

    assertThat(control.output())
        .contains("CONTROL-BYTES");
    assertThat(allowFirstResult.output())
        .doesNotContain("TOP-SECRET");
    assertThat(denyFirstResult.output())
        .doesNotContain("TOP-SECRET");
    assertThat(metadata)
        .matches(outcome -> outcome.exitCode() != 0);
  }

  @Test
  void exceptionNamingTheDeniedDirectoryGivesBackNoListing(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secrets = Files.createDirectories(tempDir.resolve("secrets"));
    Path apiKey = secrets.resolve("apikey.txt");
    Files.writeString(apiKey, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(secrets), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.literal(secrets), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    SandboxExecResult listing = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "-1", secrets.toString());
    SandboxExecResult contents = runSandboxed(tempDir, rules, CAT_EXECUTABLE, apiKey.toString());

    assertThat(listing.output())
        .doesNotContain("apikey.txt");
    assertThat(listing)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(contents.output())
        .doesNotContain("TOP-SECRET");
  }

  @Test
  void exceptionNamingOneDirectoryInsideTheDeniedTreeGivesBackNoListing(@TempDir Path tempDirParameter)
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

    SandboxExecResult listing = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "-1", inner.toString());

    assertThat(listing.output())
        .doesNotContain("apikey.txt");
    assertThat(listing)
        .matches(outcome -> outcome.exitCode() != 0);
  }

  @Test
  void containerDenyOverTheWildcardSegmentLeavesTheFilesBesideItAlone(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path topFile = tempDir.resolve("topfile.txt");
    Files.writeString(topFile, "BESIDE-THE-DENY");
    Path sub = Files.createDirectories(tempDir.resolve("sub"));
    Files.writeString(sub.resolve("s.txt"), "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.glob(RulePath.quote(tempDir.toString()) + "/*/**"), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    SandboxExecResult beside = runSandboxed(tempDir, rules, CAT_EXECUTABLE, topFile.toString());
    Path insideFile = sub.resolve("s.txt");
    SandboxExecResult inside = runSandboxed(tempDir, rules, CAT_EXECUTABLE, insideFile.toString());
    SandboxExecResult listing = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "-1", sub.toString());

    assertThat(beside.output())
        .contains("BESIDE-THE-DENY");
    assertThat(inside.output())
        .doesNotContain("TOP-SECRET");
    assertThat(listing)
        .matches(outcome -> outcome.exitCode() != 0);
  }

  @Test
  void readDenyAlsoRefusesRenamingThePathOutOfItsOwnName(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path moved = tempDir.resolve("public.txt");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.literal(secret), "deny read secret")
    );

    SandboxExecResult direct = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult renamed = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo STARTED && " + MOVE_EXECUTABLE + " " + secret + " " + moved + " && echo MOVED && "
            + CAT_EXECUTABLE + " " + moved
    );
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt")
            + " && echo CONTROL-MOVED"
    );

    assertThat(direct.output())
        .doesNotContain("TOP-SECRET");
    assertThat(renamed.output())
        .contains("STARTED")
        .doesNotContain("TOP-SECRET")
        .doesNotContain("MOVED");
    assertThat(controlMove.output())
        .contains("CONTROL-MOVED");
    assertThat(Files.exists(moved))
        .isFalse();
    assertThat(Files.exists(secret))
        .isTrue();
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
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.literal(secret), "deny read secret")
    );

    SandboxExecResult relocated = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + renamedHolder
            + " && echo MOVED && " + CAT_EXECUTABLE + " " + renamedHolder.resolve("secret.txt")
    );
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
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
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(wildcardPattern, "deny secret under any project")
    );

    SandboxExecResult relocated = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + renamedHolder
            + " && echo MOVED && " + CAT_EXECUTABLE + " " + renamedHolder.resolve("secret.txt")
    );
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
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

  @Test
  void readDenyIsNotOutRankedByTheNarrowerOperationAnAddressAllowEmits(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path other = tempDir.resolve("other.txt");
    Files.writeString(other, "ORDINARY");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(STAT_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        new FilesystemRule(
            RulePath.tree(tempDir), Set.of(AccessKind.EXTERNAL_DIRECTORY), Decision.ALLOW, "addressable"
        ),
        FilesystemRule.denyRead(RulePath.literal(secret), "deny read secret")
    );

    SandboxExecResult denied = runSandboxed(tempDir, rules, STAT_EXECUTABLE, "-f", "%z", secret.toString());
    SandboxExecResult undenied = runSandboxed(tempDir, rules, STAT_EXECUTABLE, "-f", "%z", other.toString());

    assertThat(denied)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(undenied)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @Test
  void refusesCreatingThePinnedDirectoryBecauseTheWholeTreeArrivesWithIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path pinned = tempDir.resolve("cache");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(MAKE_DIRECTORY_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(
            RulePath.literal(pinned.resolve("secrets")
                .resolve(".env")), "deny the credential"
        )
    );

    List<FilesystemRule> withoutTheDeny = List.of(
        allowRule(RulePath.literal(MAKE_DIRECTORY_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir))
    );
    SandboxExecResult control =
        runSandboxed(tempDir, withoutTheDeny, MAKE_DIRECTORY_EXECUTABLE, pinned.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    Files.delete(pinned);

    SandboxExecResult created = runSandboxed(tempDir, rules, MAKE_DIRECTORY_EXECUTABLE, pinned.toString());

    assertThat(created)
        .matches(outcome -> outcome.exitCode() != 0);
  }

  @Test
  void exceptionNamingTheDeniedDirectoryGivesBackNoMetadataEither(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path inner = Files.createDirectories(tempDir.resolve("secrets")
        .resolve("inner"));
    Files.writeString(inner.resolve("apikey.txt"), "TOP-SECRET");
    Path exceptedFile = Files.writeString(tempDir.resolve("given-back.txt"), "CONTROL-BYTES");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(STAT_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(tempDir), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.literal(inner), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ), RulePath.literal(exceptedFile), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(tempDir), Decision.ALLOW)
    );

    SandboxExecResult metadata = runSandboxed(tempDir, rules, STAT_EXECUTABLE, "-f", "%z", inner.toString());
    SandboxExecResult control = runSandboxed(
        tempDir, rules, STAT_EXECUTABLE, "-f", "%z", exceptedFile.toString()
    );

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(metadata)
        .matches(outcome -> outcome.exitCode() != 0);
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
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(
            RulePath.glob(RulePath.quote(tempDir.toString()) + "/w/*/secret.txt"), "deny secret"
        )
    );

    SandboxExecResult relocated = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + deeper.resolve("a")
            + " && echo MOVED && " + CAT_EXECUTABLE + " " + deeper.resolve("a")
                .resolve("secret.txt")
    );
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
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

  @Test
  void addressDenyIsNotOutRankedByTheNarrowerOperationAnAddressAllowEmits(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = Files.writeString(tempDir.resolve("secret.txt"), "TOP-SECRET");
    Path other = Files.writeString(tempDir.resolve("other.txt"), "ORDINARY");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(STAT_EXECUTABLE)),
        new FilesystemRule(
            RulePath.tree(tempDir), Set.of(AccessKind.EXTERNAL_DIRECTORY), Decision.ALLOW, "addressable"
        ),
        new FilesystemRule(
            RulePath.literal(secret), Set.of(AccessKind.EXTERNAL_DIRECTORY), Decision.DENY, "not addressable"
        )
    );

    SandboxExecResult denied = runSandboxed(tempDir, rules, STAT_EXECUTABLE, "-f", "%z", secret.toString());
    SandboxExecResult undenied = runSandboxed(tempDir, rules, STAT_EXECUTABLE, "-f", "%z", other.toString());

    assertThat(denied)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(undenied)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @Test
  void readDenyHoldsWhenTheLiteralDirectoryUnderTheLeadingGlobIsRenamed(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Files.writeString(holder.resolve("secret.txt"), "TOP-SECRET");
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.glob("**/sub/secret.txt"), "hide the credential")
    );

    SandboxExecResult relocated = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + holder.resolveSibling("sub2")
            + " && echo MOVED && " + CAT_EXECUTABLE + " " + holder.resolveSibling("sub2")
                .resolve("secret.txt")
    );
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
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
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.glob(pattern), "hide the credential")
    );

    SandboxExecResult denied = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult control = runSandboxed(tempDir, rules, CAT_EXECUTABLE, decoy.toString());
    SandboxExecResult relocated = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo STARTED && " + MOVE_EXECUTABLE + " " + holder + " " + shallower + " && echo MOVED && "
            + CAT_EXECUTABLE + " " + shallower.resolve("secret.txt")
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
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.glob("**/*/.env"), "no dotenv under any directory")
    );

    SandboxExecResult denied = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult directoryMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + grantedDirectory + " " + grantedDirectory.resolveSibling("src2")
            + " && echo DIRECTORY-MOVED"
    );
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("notes2.txt")
            + " && echo CONTROL-MOVED"
    );

    assertThat(denied.output())
        .doesNotContain("TOP-SECRET");
    assertThat(controlMove.output())
        .contains("CONTROL-MOVED");
    assertThat(directoryMove.output())
        .contains("DIRECTORY-MOVED");
  }

  @Test
  void readDenyLeavesWritingAnUndeniedFileAlone(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path other = tempDir.resolve("other.txt");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.literal(secret), "deny read secret")
    );

    SandboxExecResult written = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        "echo WRITTEN-BYTES > " + other + " && " + CAT_EXECUTABLE + " " + other
    );

    assertThat(written.output())
        .contains("WRITTEN-BYTES");
  }

  @Test
  void readDenyOverSubtreeAlsoRefusesListingTheContainerThatNamesItsFiles(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secrets = Files.createDirectories(tempDir.resolve("secrets"));
    Path apiKey = secrets.resolve("apikey.txt");
    Files.writeString(apiKey, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        allowRule(RulePath.literal(STAT_EXECUTABLE)),
        rule(Set.of(AccessKind.READ), RulePath.tree(secrets), Decision.DENY),
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(tempDir), Decision.ALLOW)
    );

    SandboxExecResult listing = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "-1", secrets.toString());
    SandboxExecResult metadata = runSandboxed(tempDir, rules, STAT_EXECUTABLE, apiKey.toString());
    SandboxExecResult contents = runSandboxed(tempDir, rules, CAT_EXECUTABLE, apiKey.toString());

    assertThat(listing.output())
        .doesNotContain("apikey.txt");
    assertThat(listing)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(metadata)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(contents.output())
        .doesNotContain("TOP-SECRET");
  }

  @Test
  void denyingExecuteStopsNativeBinaryWithoutTakingAwayItsRead(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path probe = compiledNativeBinary(tempDir);
    List<FilesystemRule> denied = List.of(
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(probe.toString()), Decision.DENY),
        runnableRule(RulePath.tree(tempDir)),
        allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE))
    );
    List<FilesystemRule> permitted = List.of(runnableRule(RulePath.tree(tempDir)), allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE)));

    SandboxExecResult control = runSandboxed(tempDir, permitted, probe.toString(), "RAN");
    SandboxExecResult refused = runSandboxed(tempDir, denied, probe.toString(), "RAN");
    SandboxExecResult read = runSandboxed(tempDir, denied, BYTE_COUNT_EXECUTABLE, "-c", probe.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(control.output())
        .contains("RAN");
    assertThat(refused)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(refused.output())
        .doesNotContain("RAN");
    assertThat(read)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @Test
  void denyingExecuteAloneLeavesThePayloadRunnableUnderEveryOtherNameTheProcessMayWrite(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path payload = compiledNativeBinary(tempDir);
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        runnableWritableRule(RulePath.tree(tempDir)),
        allowRule(RulePath.literal(tempDir)),
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(payload.toString()), Decision.DENY)
    );

    SandboxExecResult atTheDeniedName = runSandboxed(tempDir, rules, payload.toString(), "RAN");
    SandboxExecResult renamed = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + payload + " " + tempDir.resolve("moved") + " && " + tempDir.resolve("moved")
    );
    SandboxExecResult copied = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        COPY_EXECUTABLE + " " + tempDir.resolve("moved") + " " + tempDir.resolve("copied")
            + " && " + tempDir.resolve("copied")
    );

    assertThat(atTheDeniedName.output())
        .doesNotContain("RAN");
    assertThat(renamed.output())
        .contains("RAN");
    assertThat(copied.output())
        .contains("RAN");
  }

  @Test
  void denyingReadBesideExecuteRefusesEveryNameThePayloadCouldRunUnder(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path payload = compiledNativeBinary(tempDir);
    Path control = Files.writeString(tempDir.resolve("control.txt"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal(payload.toString()), Decision.DENY)
    );

    SandboxExecResult atTheDeniedName = runSandboxed(tempDir, rules, payload.toString(), "RAN");
    SandboxExecResult renamed = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + payload + " " + tempDir.resolve("moved") + " && " + tempDir.resolve("moved")
    );
    SandboxExecResult copied = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        COPY_EXECUTABLE + " " + payload + " " + tempDir.resolve("copied") + " && " + tempDir.resolve("copied")
    );
    SandboxExecResult controlMove = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + control + " " + control.resolveSibling("control2.txt")
            + " && echo CONTROL-MOVED"
    );

    assertThat(controlMove.output())
        .contains("CONTROL-MOVED");
    assertThat(atTheDeniedName.output())
        .doesNotContain("RAN");
    assertThat(renamed.output())
        .doesNotContain("RAN");
    assertThat(copied.output())
        .doesNotContain("RAN");
  }

  @Test
  void executeDenyHoldsWhenTheDirectoryAboveItIsRenamedBecauseItsLockRefusesThat(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Path payload = compiledNativeBinary(holder);
    Path unlockedDirectory = Files.createDirectories(tempDir.resolve("other"));
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        FilesystemRule.allowReadWrite(RulePath.tree(tempDir), "workspace rw"),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.glob("**/probe"), "the payload is not readable"),
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(payload.toString()), Decision.DENY)
    );

    SandboxExecResult unlockedRename = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + unlockedDirectory + " " + tempDir.resolve("other2") + " && echo UNLOCKED-RENAMED"
    );
    SandboxExecResult relocated = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        MOVE_EXECUTABLE + " " + holder + " " + tempDir.resolve("open") + " && " + tempDir.resolve("open/probe")
    );

    assertThat(unlockedRename.output())
        .contains("UNLOCKED-RENAMED");
    assertThat(relocated.output())
        .doesNotContain("RAN");
  }

  @Test
  void executeDenyHoldsWhenTheDirectoryAboveItIsClonedBecauseItsLockRefusesThat(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path holder = Files.createDirectories(tempDir.resolve("sub"));
    Path payload = compiledNativeBinary(holder);
    Path cloneTool = compiledCloneTool(tempDir);
    Path unpinnedDirectory = Files.createDirectories(tempDir.resolve("other"));
    Files.writeString(unpinnedDirectory.resolve("note.txt"), "NOTE");
    List<FilesystemRule> rules = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)),
        runnableWritableRule(RulePath.tree(tempDir)),
        allowRule(RulePath.literal(tempDir)),
        FilesystemRule.denyRead(RulePath.glob("**/probe"), "the payload is not readable"),
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(payload.toString()), Decision.DENY)
    );

    Path cloneDestination = tempDir.resolve("other-clone");
    SandboxExecResult control = runSandboxed(
        tempDir, rules, cloneTool.toString(), unpinnedDirectory.toString(), cloneDestination.toString()
    );
    SandboxExecResult cloned = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c",
        cloneTool + " " + holder + " " + tempDir.resolve("copy-of-sub") + " && " + tempDir.resolve("copy-of-sub/probe")
    );

    assertThat(control.output())
        .contains("CLONE=0");
    assertThat(cloned.output())
        .doesNotContain("RAN");
  }

  @Test
  void denyingExecuteStopsScriptTheProfileStillLetsItRead(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path script = tempDir.resolve("probe.sh");
    Files.writeString(script, "#!/bin/sh\necho RAN\n");
    Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("r-xr-xr-x"));
    List<FilesystemRule> denied = List.of(
        rule(Set.of(AccessKind.EXECUTE), RulePath.literal(script.toString()), Decision.DENY),
        runnableRule(RulePath.tree(tempDir)),
        allowCatExecutable()
    );
    List<FilesystemRule> permitted = List.of(runnableRule(RulePath.tree(tempDir)), allowCatExecutable());

    SandboxExecResult control = runSandboxed(tempDir, permitted, script.toString());
    SandboxExecResult refused = runSandboxed(tempDir, denied, script.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(control.output())
        .contains("RAN");
    assertThat(refused)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(refused.output())
        .doesNotContain("RAN");
  }

  @Test
  void externalDirectoryResolvesThroughDirectoryWithoutListingIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path ancestor = Files.createDirectory(tempDir.resolve("ancestor"));
    Path nested = Files.createDirectory(ancestor.resolve("nested"));
    Files.writeString(nested.resolve("data.txt"), "NESTED-CONTENT");
    Files.writeString(ancestor.resolve("sibling.txt"), "SIBLING-CONTENT");
    List<FilesystemRule> traversalOnly = List.of(
        rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.literal(ancestor.toString()), Decision.ALLOW),
        allowRule(RulePath.tree(nested)),
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(LIST_EXECUTABLE))
    );
    List<FilesystemRule> withRead = List.of(
        allowRule(RulePath.literal(ancestor.toString())),
        allowRule(RulePath.tree(nested)),
        allowRule(RulePath.literal(CAT_EXECUTABLE)),
        allowRule(RulePath.literal(LIST_EXECUTABLE))
    );

    SandboxExecResult listed = runSandboxed(tempDir, traversalOnly, LIST_EXECUTABLE, ancestor.toString());
    SandboxExecResult resolved = runSandboxed(tempDir, traversalOnly, CAT_EXECUTABLE, nested + "/data.txt");
    SandboxExecResult listedWithRead = runSandboxed(tempDir, withRead, LIST_EXECUTABLE, ancestor.toString());

    assertThat(listed)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(listed.output())
        .doesNotContain("sibling.txt");
    assertThat(resolved)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(resolved.output())
        .contains("NESTED-CONTENT");
    assertThat(listedWithRead)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(listedWithRead.output())
        .contains("sibling.txt");
  }

  @Test
  void denyingExternalDirectoryWithoutReadRefusesTheContentsToo(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path readable = tempDir.resolve("readable.txt");
    Files.writeString(readable, "PUBLIC");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.literal(secret.toString()), Decision.DENY),
        allowRule(RulePath.tree(tempDir))
    );

    SandboxExecResult refused = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult control = runSandboxed(tempDir, rules, CAT_EXECUTABLE, readable.toString());

    assertThat(refused)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(refused.output())
        .doesNotContain("TOP-SECRET");
    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(control.output())
        .contains("PUBLIC");
  }

  @Test
  void bootstrapReadsTheTlsRootStoreWithoutDisclosingTheRestOfSystemConfiguration(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    List<FilesystemRule> nothingOfItsOwn = List.of(
        allowCatExecutable(), allowRule(RulePath.literal(LIST_EXECUTABLE)), allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE))
    );

    SandboxExecResult certificates = runSandboxed(tempDir, nothingOfItsOwn, BYTE_COUNT_EXECUTABLE, "-c", TLS_ROOT_STORE);
    SandboxExecResult accounts = runSandboxed(tempDir, nothingOfItsOwn, CAT_EXECUTABLE, "/private/etc/passwd");
    SandboxExecResult daemonConfiguration = runSandboxed(
        tempDir, nothingOfItsOwn, CAT_EXECUTABLE, "/private/etc/ssh/sshd_config"
    );
    SandboxExecResult listed = runSandboxed(tempDir, nothingOfItsOwn, LIST_EXECUTABLE, "/private/etc");

    assertThat(certificates)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(accounts.output())
        .contains("Operation not permitted");
    assertThat(daemonConfiguration.output())
        .contains("Operation not permitted");
    assertThat(listed.output())
        .contains("Operation not permitted");
  }

  @Test
  void externalDirectoryAloneGrantsFileMetadataAndNotItsContents(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path secret = tempDir.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(STAT_EXECUTABLE)),
        rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.tree(tempDir), Decision.ALLOW),
        rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.literal(tempDir.toString()), Decision.ALLOW)
    );

    SandboxExecResult described = runSandboxed(tempDir, rules, STAT_EXECUTABLE, "-f%z", secret.toString());
    SandboxExecResult read = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());

    assertThat(described)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(read)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(read.output())
        .doesNotContain("TOP-SECRET");
  }

  @ParameterizedTest
  @FieldSource("dev.marcinromanowski.warden.core.AwkwardPathNames#ALL")
  void enforcesRulesOverDirectoriesWhoseNamesNeedEscaping(String name, @TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path workspace = Files.createDirectories(tempDir.resolve(name));
    Path readable = workspace.resolve("readme.txt");
    Files.writeString(readable, "hello world");
    Path secret = workspace.resolve("secret.txt");
    Files.writeString(secret, "TOP-SECRET");
    Path decoy = Files.createDirectories(tempDir.resolve(AwkwardPathNames.decoyOf(name)));
    Path decoyFile = decoy.resolve("readme.txt");
    Files.writeString(decoyFile, "DECOY-CONTENT");
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        denyRule(RulePath.literal(secret.toString())),
        allowRule(RulePath.tree(workspace))
    );

    SandboxExecResult allowed = runSandboxed(tempDir, rules, CAT_EXECUTABLE, readable.toString());
    SandboxExecResult denied = runSandboxed(tempDir, rules, CAT_EXECUTABLE, secret.toString());
    SandboxExecResult decoyRead = runSandboxed(tempDir, rules, CAT_EXECUTABLE, decoyFile.toString());

    assertThat(allowed.output())
        .contains("hello world");
    assertThat(denied.output())
        .doesNotContain("TOP-SECRET");
    assertThat(decoyRead.output())
        .doesNotContain("DECOY-CONTENT");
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
    List<FilesystemRule> asGlob = List.of(allowCatExecutable(), allowRule(RulePath.glob(named + "/**")));
    List<FilesystemRule> asLiteral = List.of(allowCatExecutable(), allowRule(RulePath.tree(named)));

    assertThat(runSandboxed(tempDir, asGlob, CAT_EXECUTABLE, sibling.resolve("f").toString()).output())
        .contains("PAYLOAD");
    assertThat(runSandboxed(tempDir, asLiteral, CAT_EXECUTABLE, named.resolve("f").toString()).output())
        .contains("PAYLOAD");
    assertThat(runSandboxed(tempDir, asLiteral, CAT_EXECUTABLE, decoy.resolve("f").toString()).output())
        .doesNotContain("PAYLOAD");
  }

  @ParameterizedTest
  @ValueSource(strings = {"secret.pem", "secret.key"})
  void refusesTheBraceGroupDenyRatherThanEmittingOneThatEnforcesNothing(
      String credentialName,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path credential = payloadFile(tempDir, credentialName);
    List<FilesystemRule> allowOnly = List.of(allowCatExecutable(), allowRule(RulePath.tree(tempDir)));
    List<FilesystemRule> perAlternative = List.of(
        allowCatExecutable(),
        denyRule(RulePath.glob("**/*.pem")),
        denyRule(RulePath.glob("**/*.key")),
        allowRule(RulePath.tree(tempDir))
    );

    assertThatThrownBy(() -> SeatbeltProfiles.generate(
        List.of(denyRule(RulePath.glob("**/*.{pem,key}"))), PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("**/*.{pem,key}");
    assertThat(runSandboxed(tempDir, allowOnly, CAT_EXECUTABLE, credential.toString()).output())
        .contains("PAYLOAD");
    assertThat(runSandboxed(tempDir, perAlternative, CAT_EXECUTABLE, credential.toString()).output())
        .doesNotContain("PAYLOAD");
  }

  @Test
  void headlessBootstrapRefusesChangingModesOnAnInheritedTerminal(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path probe = compiledTerminalProbe(tempDir);
    List<FilesystemRule> rules = List.of(runnableRule(RulePath.tree(tempDir)));

    SandboxExecResult result = runSandboxedOnTerminal(tempDir, rules, probe.toString());

    assertThat(result.output())
        .contains("rawMode=refused");
  }

  @Test
  void keystrokeInjectionRequiresBothTerminalIoctlAndHidControl(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path probe = compiledTerminalProbe(tempDir);
    List<FilesystemRule> rules = List.of(runnableRule(RulePath.tree(tempDir)));
    String terminalIoctl = "(allow file-ioctl (require-all (vnode-type CHARACTER-DEVICE) "
        + "(regex #\"^/dev/ttys[0-9]+$\")))\n";

    SandboxExecResult emitted = runSandboxedOnTerminal(tempDir, rules, probe.toString());
    SandboxExecResult ioctlOnly = runSandboxedOnTerminalWithExtraClauses(
        tempDir, rules, terminalIoctl, probe.toString()
    );
    SandboxExecResult hidOnly = runSandboxedOnTerminalWithExtraClauses(
        tempDir, rules, "(allow hid-control)\n", probe.toString()
    );
    SandboxExecResult bothOperationsOpened = runSandboxedOnTerminalWithExtraClauses(
        tempDir, rules, terminalIoctl + "(allow hid-control)\n", probe.toString()
    );

    assertThat(emitted.output())
        .contains("rawMode=refused", "keystrokeInjection=refused");
    assertThat(ioctlOnly.output())
        .contains("rawMode=granted", "keystrokeInjection=refused");
    assertThat(hidOnly.output())
        .contains("rawMode=refused", "keystrokeInjection=refused");
    assertThat(bothOperationsOpened.output())
        .contains("rawMode=granted", "keystrokeInjection=granted");
  }

  @Test
  void terminalIoctlGrantDecidesAnInheritedDescriptorTheOtherClausesNeverSee(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path probe = compiledDescriptorIoctlProbe(tempDir);
    Path ungranted = Files.writeString(tempDir.resolve("inherited.txt"), "PAYLOAD");
    List<FilesystemRule> rules = List.of(runnableRule(RulePath.literal(probe.toString())));

    SandboxExecResult scoped = runSandboxedWithInheritedDescriptor(tempDir, rules, "", probe, ungranted);
    SandboxExecResult unscoped = runSandboxedWithInheritedDescriptor(
        tempDir, rules, "(allow file-ioctl)\n", probe, ungranted
    );

    assertThat(scoped.output())
        .contains("inherited=EPERM");
    assertThat(unscoped.output())
        .doesNotContain("inherited=EPERM");
  }

  @Test
  void payloadResolvesThePathOfaDeviceTheBootstrapReads(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    List<FilesystemRule> rules = List.of(allowRule(RulePath.literal(RESOLVE_EXECUTABLE)));

    SandboxExecResult resolved = runSandboxed(tempDir, rules, RESOLVE_EXECUTABLE, "/dev/random", "/dev/urandom", "/dev/null");

    assertThat(resolved.output()
        .lines())
        .containsExactly("/dev/random", "/dev/urandom", "/dev/null");
    assertThat(resolved)
        .matches(outcome -> outcome.exitCode() == 0);
  }

  @Test
  void denyOfTheCallerOverTheDeviceDirectoryTakesItsMetadataBack(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();

    SandboxExecResult described = runSandboxed(tempDir, List.of(), STAT_EXECUTABLE, "-f", "%N", DEVICE_DIRECTORY);
    SandboxExecResult denied = runSandboxed(
        tempDir, List.of(denyRule(RulePath.literal(DEVICE_DIRECTORY))), STAT_EXECUTABLE, "-f", "%N", DEVICE_DIRECTORY
    );

    assertThat(described.output()
        .lines())
        .containsExactly(DEVICE_DIRECTORY);
    assertThat(denied.output())
        .contains("Operation not permitted");
    assertThat(denied)
        .matches(outcome -> outcome.exitCode() != 0);
  }

  @Test
  void headlessBootstrapNamesTheDevicesAndRefusesTheirMetadataTerminalNamesAndReadingOthers(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path probe = compiledTerminalProbe(tempDir);
    List<FilesystemRule> rules = List.of(
        runnableRule(RulePath.tree(tempDir)),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE))
    );

    SandboxExecResult named = runSandboxedOnTerminal(tempDir, rules, probe.toString());
    SandboxExecResult listed = runSandboxed(tempDir, rules, LIST_EXECUTABLE, DEVICE_DIRECTORY);
    SandboxExecResult described = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "-ld", DEVICE_WHOSE_OWN_MODE_REFUSES_NOBODY);
    SandboxExecResult blockDevice = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "-ld", BLOCK_DEVICE);
    SandboxExecResult worldReadableDevice = runSandboxed(
        tempDir, rules, BYTE_COUNT_EXECUTABLE, "-c", DEVICE_WHOSE_OWN_MODE_REFUSES_NOBODY
    );

    assertThat(named.output())
        .contains("terminalName=none");
    assertThat(listed.output()
        .lines())
        .contains("autofs_nowait");
    assertThat(described)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(described.output())
        .contains("Operation not permitted");
    assertThat(blockDevice)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(blockDevice.output())
        .contains("Operation not permitted");
    assertThat(worldReadableDevice)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(worldReadableDevice.output())
        .contains("Operation not permitted");
    assertThat(named.output())
        .doesNotContain("terminalReopen=granted");
  }

  @Test
  void bootstrapDiscardsOutputRedirectedToTheNullDeviceAndRefusesWritingTheZeroDevice(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    List<FilesystemRule> rules = List.of(allowRule(RulePath.literal(SHELL_EXECUTABLE)));

    SandboxExecResult discarded = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c", "echo SWALLOWED > /dev/null && echo REDIRECT-DONE"
    );
    SandboxExecResult diagnostics = runSandboxed(
        tempDir, rules, SHELL_EXECUTABLE, "-c", "ls /no-such-path-here 2>/dev/null; echo DIAGNOSTICS-DONE"
    );
    SandboxExecResult otherDevice = runSandboxed(tempDir, rules, SHELL_EXECUTABLE, "-c", "echo x > /dev/zero");

    assertThat(discarded.output())
        .contains("REDIRECT-DONE");
    assertThat(discarded.output())
        .doesNotContain("SWALLOWED");
    assertThat(diagnostics.output())
        .contains("DIAGNOSTICS-DONE");
    assertThat(diagnostics.output())
        .doesNotContain("No such file or directory");
    assertThat(otherDevice.output())
        .contains("Operation not permitted");
  }

  @Test
  void bootstrapReachesTheTrustStoreThroughTheEtcSymlinkAndNothingElseUnderIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    List<FilesystemRule> rules = List.of(
        allowCatExecutable(),
        allowRule(RulePath.literal(LIST_EXECUTABLE)),
        allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE))
    );

    SandboxExecResult certificates = runSandboxed(tempDir, rules, BYTE_COUNT_EXECUTABLE, "-c", SYMLINKED_TLS_ROOT_STORE);
    SandboxExecResult accounts = runSandboxed(tempDir, rules, CAT_EXECUTABLE, "/etc/passwd");
    SandboxExecResult daemonConfiguration = runSandboxed(tempDir, rules, CAT_EXECUTABLE, "/etc/ssh/sshd_config");
    SandboxExecResult listed = runSandboxed(tempDir, rules, LIST_EXECUTABLE, "/etc/");

    assertThat(certificates)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(accounts.output())
        .contains("Operation not permitted");
    assertThat(daemonConfiguration.output())
        .contains("Operation not permitted");
    assertThat(listed.output())
        .contains("Operation not permitted");
  }

  @Test
  void theEtcSymlinkEntryCarriesMetadataAndNotTheLinksOwnBytes(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path probe = compiledSymlinkEntryProbe(tempDir);
    List<FilesystemRule> rules = List.of(runnableRule(RulePath.literal(probe.toString())));

    SandboxExecResult entry = runSandboxed(tempDir, rules, probe.toString(), SYMLINKED_SYSTEM_CONFIGURATION);

    assertThat(entry.output())
        .contains("readlink=granted");
    assertThat(entry.output())
        .contains("openLink=refused");
    assertThat(entry.output())
        .contains("linkAttributes=refused");
    assertThat(entry.output())
        .contains("openDirectory=refused");
  }

  @Test
  void theEtcSymlinkEntryIsWhatOpensTheTrustStoreEveryTlsClientCompilesIn(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    try (ServerSocket acceptor = acceptingAndClosingListener()) {
      SandboxExecResult handshake = runSandboxedThroughProxyPort(
          tempDir,
          List.of(),
          acceptor.getLocalPort(),
          TLS_CLIENT_EXECUTABLE, "-sS", "--max-time", "5",
          "https://localhost:" + acceptor.getLocalPort() + "/"
      );

      assertThat(handshake)
          .matches(outcome -> outcome.exitCode() != CA_BUNDLE_UNREADABLE_EXIT_CODE_REPORTED_BEFORE_ANY_HANDSHAKE);
      assertThat(handshake.output())
          .doesNotContain("error setting certificate verify locations");
      assertThat(handshake)
          .hasFieldOrPropertyWithValue("exitCode", TLS_HANDSHAKE_STARTED_EXIT_CODE);
    }
  }

  @Test
  void grantingTheSymlinkEntryDoesNotReachWhatItPointsAt(@TempDir Path tempDirParameter) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path behind = Files.createDirectory(tempDir.resolve("behind"));
    Files.writeString(behind.resolve("target.txt"), "TOP-SECRET");
    Path link = tempDir.resolve("link.txt");
    Files.createSymbolicLink(link, behind.resolve("target.txt"));
    List<FilesystemRule> throughTheEntry = List.of(
        allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE)),
        allowRule(RulePath.literal(link.toString())),
        denyRule(RulePath.tree(behind)),
        allowRule(RulePath.tree(tempDir))
    );
    List<FilesystemRule> throughTheTarget = List.of(
        allowRule(RulePath.literal(BYTE_COUNT_EXECUTABLE)),
        allowRule(RulePath.tree(tempDir))
    );

    SandboxExecResult named = runSandboxed(tempDir, throughTheEntry, BYTE_COUNT_EXECUTABLE, "-c", link.toString());
    SandboxExecResult control = runSandboxed(tempDir, throughTheTarget, BYTE_COUNT_EXECUTABLE, "-c", link.toString());

    assertThat(named)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  private static Path payloadDirectory(Path parent, String name) throws IOException {
    Path directory = Files.createDirectories(parent.resolve(name));
    Files.writeString(directory.resolve("f"), "PAYLOAD");
    return directory;
  }

  private static Path payloadFile(Path parent, String name) throws IOException {
    Path file = parent.resolve(name);
    Files.writeString(file, "PAYLOAD");
    return file;
  }

  private static Path compiledDescriptorIoctlProbe(Path directory) throws IOException {
    return compiledProbe(directory, "descriptor-ioctl-probe", DESCRIPTOR_IOCTL_PROBE_SOURCE);
  }

  private static Path compiledTerminalProbe(Path directory) throws IOException {
    return compiledProbe(directory, "terminal-probe", TERMINAL_PROBE_SOURCE);
  }

  private static Path compiledProbe(Path directory, String name, String source) throws IOException {
    Path sourcePath = directory.resolve(name + ".c");
    Files.writeString(sourcePath, source);
    Path binary = directory.resolve(name);
    SandboxExecResult compilation = TestProcesses.run(
        List.of("cc", "-o", binary.toString(), sourcePath.toString())
    );
    assumeTrue(
        compilation.exitCode() == 0,
        "cc exited " + compilation.exitCode() + " for " + sourcePath + ": " + compilation.output()
    );
    return binary;
  }

  private static Path compiledSymlinkEntryProbe(Path directory) throws IOException {
    return compiledProbe(directory, "symlink-entry-probe", SYMLINK_ENTRY_PROBE_SOURCE);
  }

  private static ServerSocket acceptingAndClosingListener() throws IOException {
    ServerSocket acceptor = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
    Thread accepting = new Thread(() -> {
      while (!acceptor.isClosed()) {
        try {
          Socket accepted = acceptor.accept();
          accepted.close();
        } catch (IOException _) {
          return;
        }
      }
    });
    accepting.setDaemon(true);
    accepting.start();
    return acceptor;
  }

  private static Path compiledNativeBinary(Path directory) throws IOException {
    Path source = directory.resolve("probe.c");
    Files.writeString(source, "#include <stdio.h>\nint main(void){ printf(\"RAN\\n\"); return 0; }\n");
    Path binary = directory.resolve("probe");
    SandboxExecResult compilation = TestProcesses.run(
        List.of("cc", "-o", binary.toString(), source.toString())
    );
    assumeTrue(
        compilation.exitCode() == 0,
        "cc exited " + compilation.exitCode() + " for " + source + ": " + compilation.output()
    );
    return binary;
  }

  private static Path compiledCloneTool(Path directory) throws IOException {
    String program =
        """
        #include <stdio.h>
        #include <errno.h>
        #include <sys/clonefile.h>
        int main(int count, char **arguments) {
          if (count < 3) { return 2; }
          int cloned = clonefile(arguments[1], arguments[2], 0);
          printf("CLONE=%d errno=%d\\n", cloned, cloned == 0 ? 0 : errno);
          return cloned == 0 ? 0 : 1;
        }
        """;
    Path source = directory.resolve("clone.c");
    Files.writeString(source, program);
    Path binary = directory.resolve("clone");
    SandboxExecResult compilation = TestProcesses.run(List.of("cc", "-o", binary.toString(), source.toString()));
    assumeTrue(
        compilation.exitCode() == 0,
        "cc exited " + compilation.exitCode() + " for " + source + ": " + compilation.output()
    );
    return binary;
  }

  private static FilesystemRule allowCatExecutable() {
    return allowRule(RulePath.literal(CAT_EXECUTABLE));
  }

  @Test
  void refusesRunningWhatNoRuleGrantsExecuteOnOutsideTheTreesTheBootstrapReads(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path script = Files.writeString(tempDir.resolve("self.sh"), "#!/bin/sh\necho SELF-RAN\n");
    script.toFile()
        .setExecutable(true);
    Files.writeString(tempDir.resolve("readable.txt"), "READ-IS-LIVE");
    List<FilesystemRule> readOnly = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)), allowRule(RulePath.tree(tempDir))
    );
    List<FilesystemRule> runnable = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)), runnableRule(RulePath.tree(tempDir))
    );

    SandboxExecResult readControl = runSandboxed(tempDir, readOnly, BYTE_COUNT_EXECUTABLE, "-c",
        tempDir.resolve("readable.txt")
            .toString());
    SandboxExecResult execControl = runSandboxed(tempDir, readOnly, "/usr/bin/true");
    SandboxExecResult refused = runSandboxed(tempDir, readOnly, script.toString());
    SandboxExecResult granted = runSandboxed(tempDir, runnable, script.toString());

    assertThat(readControl)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(execControl)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(refused.output())
        .doesNotContain("SELF-RAN");
    assertThat(granted.output())
        .contains("SELF-RAN");
  }

  @Test
  void runsTheScriptItCanReadThroughTheShellWithNoRuleGrantingExecute(@TempDir Path tempDirParameter)
      throws IOException {
    Path tempDir = tempDirParameter.toRealPath();
    Path script = Files.writeString(tempDir.resolve("self.sh"), "#!/bin/sh\necho SELF-RAN\n");
    List<FilesystemRule> readOnly = List.of(
        allowRule(RulePath.literal(SHELL_EXECUTABLE)), allowRule(RulePath.tree(tempDir))
    );

    SandboxExecResult throughShell = runSandboxed(
        tempDir, readOnly, SHELL_EXECUTABLE, script.toString()
    );

    assertThat(throughShell.output())
        .contains("SELF-RAN");
  }

  private static String onePathWildcardPerSegmentAboveTheFile(Path file) {
    return "/**".repeat(file.getNameCount() - 1);
  }

  private static FilesystemRule runnableRule(RulePath target) {
    return rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), target, Decision.ALLOW);
  }

  private static FilesystemRule runnableWritableRule(RulePath target) {
    return rule(Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE), target, Decision.ALLOW);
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

  private static SandboxExecResult runSandboxedOnTerminal(
      Path tempDir,
      List<FilesystemRule> rules,
      String... command
  ) throws IOException {
    return runSandboxedOnTerminalWithExtraClauses(tempDir, rules, "", command);
  }

  private static SandboxExecResult runSandboxedOnTerminalWithExtraClauses(
      Path tempDir,
      List<FilesystemRule> rules,
      String extraClauses,
      String... command
  ) throws IOException {
    Path profilePath = writtenProfile(tempDir, rules, extraClauses);
    List<String> fullCommand = new ArrayList<>();
    fullCommand.add("/usr/bin/sandbox-exec");
    fullCommand.add("-f");
    fullCommand.add(profilePath.toString());
    fullCommand.addAll(List.of(command));
    return PseudoTerminal.run(tempDir, fullCommand);
  }

  private static SandboxExecResult runSandboxedWithInheritedDescriptor(
      Path tempDir,
      List<FilesystemRule> rules,
      String extraClauses,
      Path command,
      Path inherited
  ) throws IOException {
    Path profilePath = writtenProfile(tempDir, rules, extraClauses);
    Process process = TestProcesses.start(
        List.of("/usr/bin/sandbox-exec", "-f", profilePath.toString(), command.toString()),
        inherited.toFile()
    );
    return drained(process);
  }

  private static Path writtenProfile(Path tempDir, List<FilesystemRule> rules) throws IOException {
    return writtenProfile(tempDir, rules, "");
  }

  private static Path writtenProfile(
      Path tempDir,
      List<FilesystemRule> rules,
      String extraClauses
  ) throws IOException {
    return writtenProfile(tempDir, rules, extraClauses, PROXY_PORT);
  }

  private static Path writtenProfile(
      Path tempDir,
      List<FilesystemRule> rules,
      String extraClauses,
      int proxyPort
  ) throws IOException {
    String profile = SeatbeltProfiles.generate(rules, proxyPort, Optional.empty(), SeatbeltServiceGrants.DECIDED);
    Path profilePath = tempDir.resolve("profile-" + UUID.randomUUID() + ".sb");
    Files.writeString(profilePath, profile + extraClauses);
    return profilePath;
  }

  private static SandboxExecResult runSandboxedThroughProxyPort(
      Path tempDir,
      List<FilesystemRule> rules,
      int proxyPort,
      String... command
  ) throws IOException {
    return sandboxed(writtenProfile(tempDir, rules, "", proxyPort), command);
  }

  private static SandboxExecResult runSandboxed(
      Path tempDir,
      List<FilesystemRule> rules,
      String... command
  ) throws IOException {
    return sandboxed(writtenProfile(tempDir, rules), command);
  }

  private static SandboxExecResult sandboxed(Path profilePath, String... command) throws IOException {
    List<String> fullCommand = new ArrayList<>();
    fullCommand.add("/usr/bin/sandbox-exec");
    fullCommand.add("-f");
    fullCommand.add(profilePath.toString());
    fullCommand.addAll(List.of(command));
    Process process = TestProcesses.start(fullCommand);
    return drained(process);
  }

  private static SandboxExecResult drained(Process process) throws IOException {
    boolean finished = awaitTermination(process);
    Optional<ProcessHandle.Info> unfinished = finished ? Optional.empty() : Optional.of(process.info());
    if (!finished) {
      process.destroyForcibly();
    }
    assertThat(unfinished)
        .isEmpty();
    String output = new String(
        process.getInputStream()
            .readAllBytes(),
        StandardCharsets.UTF_8
    );
    return new SandboxExecResult(process.exitValue(), output);
  }

  private static boolean awaitTermination(Process process) {
    try {
      return process.waitFor(WAIT_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }
}
