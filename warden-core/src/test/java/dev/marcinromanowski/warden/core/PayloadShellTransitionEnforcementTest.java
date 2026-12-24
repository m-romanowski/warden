package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadShellTransitionEnforcementTest {

  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final String LOADER_SPOKE = "warden payload loader";
  private static final String COMPLAINING_DENIES =
      "#!/bin/sh\ncase \" $* \" in *\" -a \"*) /usr/bin/sed -i 's/^\\(profile warden-denies-[0-9a-f]* flags=(attach_disconnected\\))/"
          + "\\1,complain)/' \"$3\" ;; esac\nexec " + GeneratedPolicyHelper.INSTALLED_PARSER + " \"$@\"\n";
  private static final String MARKING_SHELL =
      """
      #define _GNU_SOURCE
      #include <fcntl.h>
      #include <string.h>
      #include <sys/syscall.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        static char context[4096];
        unsigned int size = sizeof context;
        int out = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (argc != 2 || out < 0) {
          return 3;
        }
        long read = syscall(459, 100, context, &size, 0);
        const char *label = read > 0 ? context + 32 : "unreadable";
        return write(out, label, strlen(label)) < 0;
      }
      """;

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @ParameterizedTest
  @ValueSource(strings = {"warden-bwrap-", "warden-unpriv-"})
  void eachTransitionRunsNoInstructionOfThePayloadShellOnceTheDeniesAreRemoved(String plumbing) throws IOException {
    String id = GeneratedPolicyHelper.newSessionId();
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(id);
    Path markers = Files.createDirectory(scratch.toRealPath()
        .resolve("markers"));
    try (BwrapSession session = BwrapSessionStore.open(id, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO)) {
      Path shell = Files.copy(ServiceRoutes.compile(scratch, "marking-shell", MARKING_SHELL), session.sessionDirectory()
          .resolve(BwrapSessionPaths.PAYLOAD_SHELL_FILE_NAME));
      loadGrantingWrites(names, session, markers);
      SandboxExecResult whole = enter(plumbing + id, shell, markers.resolve("whole"));
      KernelProfiles.remove(scratch, names.deniesProfile());
      SandboxExecResult incomplete = enter(plumbing + id, shell, markers.resolve("incomplete"));
      System.out.println("OBSERVED " + plumbing + " whole exit=" + whole.exitCode() + " incomplete exit=" + incomplete.exitCode() + " "
          + incomplete.output()
          .strip());

      assertThat(whole.exitCode())
          .isZero();
      assertThat(Files.readString(markers.resolve("whole")))
          .contains(names.all());
      assertThat(KernelProfiles.of(id))
          .hasSize(3);
      assertThat(incomplete.exitCode())
          .isNotZero();
      assertThat(markers.resolve("incomplete"))
          .doesNotExist();
    }
  }

  @Test
  void launchWhoseDeniesAreRemovedAfterTheLoadWasCheckedRunsNeitherThePayloadShellNorThePayload() throws IOException {
    Path whole = root("whole");
    Path incomplete = root("incomplete");
    SeamedCaptureLaunchHost untouched = SeamedCaptureLaunchHost.beforeTheStart(_ -> {});
    SeamedCaptureLaunchHost removing = SeamedCaptureLaunchHost.beforeTheStart(session -> {
      try {
        KernelProfiles.remove(scratch, AppArmorSessionProfileNames.of(String.valueOf(session.root()
            .getFileName()))
            .deniesProfile());
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
    });

    final Throwable control = catchThrowable(() -> launchUntilItWritesLabelsOrEnds(untouched, whole));
    Throwable refused = catchThrowable(() -> launchUntilItWritesLabelsOrEnds(removing, incomplete));
    String log = Files.readString(incomplete.resolveSibling("incomplete.log"));
    System.out.println("OBSERVED launch " + refused + " log " + log);

    assertThat(control)
        .isNull();
    assertThat(LabelWriter.read(whole))
        .isNotEmpty()
        .allMatch(label -> label.startsWith(AppArmorSessionProfileNames.of(untouched.sessionId())
            .stackedLabel()));
    assertThat(LabelWriter.read(incomplete))
        .isEmpty();
    assertThat(log)
        .contains(BwrapSessionPaths.PAYLOAD_SHELL_FILE_NAME)
        .doesNotContain(LOADER_SPOKE);
  }

  @Test
  void loadWhoseDeniesOnlyComplainIsRefusedWhereTheSameLoadInEnforceModePasses() throws Exception {
    AppArmorSessionProfileNames complaining = AppArmorSessionProfileNames.forNewSession();
    AppArmorSessionProfileNames enforcing = AppArmorSessionProfileNames.forNewSession();
    try (GeneratedPolicyHelper complains = GeneratedPolicyHelper.in(scratch)
        .parserScript(COMPLAINING_DENIES)
        .build();
        GeneratedPolicyHelper enforces = GeneratedPolicyHelper.in(scratch)
            .handingOffParser(Duration.ZERO)
            .build()) {
      HelperRun first = complains.run(List.of(), HelperBodies.READING_EVERYTHING, "load", complaining.sessionId());
      HelperRun second = enforces.run(List.of(), HelperBodies.READING_EVERYTHING, "load", enforcing.sessionId());

      Throwable refused = catchThrowable(() -> LoadedProfiles.requireEnforced(LoadedProfiles.ON_THIS_HOST, complaining));
      Throwable passed = catchThrowable(() -> LoadedProfiles.requireEnforced(LoadedProfiles.ON_THIS_HOST, enforcing));

      assertThat(List.of(first.exit(), second.exit()))
          .containsOnly(0);
      assertThat(refused)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining(complaining.deniesProfile() + " in complain mode");
      assertThat(passed)
          .isNull();
    } finally {
      LeftSessions.unloadIfLoaded(complaining.sessionId());
      LeftSessions.unloadIfLoaded(enforcing.sessionId());
    }
  }

  private static void loadGrantingWrites(AppArmorSessionProfileNames names, BwrapSession session, Path markers) {
    Set<Path> mounts = BwrapArgvGenerator.pathsThisBootstrapMountsOver();
    List<FilesystemRule> rules = List.of(FilesystemRule.allowReadWrite(RulePath.tree(markers), "markers"));
    AppArmorSessionPolicy.load(ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(rules, mounts), names,
        new BwrapSessionPaths(session.sessionDirectory(), false), SandboxTimeouts.defaults(), mounts, TestHostTools.SUDO);
  }

  private static SandboxExecResult enter(String profile, Path shell, Path marker) throws IOException {
    return TestProcesses.run(List.of("aa-exec", "-p", profile, "--", "/bin/sh", "-c", "exec \"$0\" \"$1\"", shell.toString(),
        marker.toString()));
  }

  private static void launchUntilItWritesLabelsOrEnds(BwrapLaunchHost host, Path root) throws IOException {
    List<String> payload = LabelWriter.command(LabelWriter.compiledIn(root), root);
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(HeldStartProbe.request(root, payload))) {
      long deadline = System.nanoTime() + END_LIMIT.toNanos();
      while (process.isAlive() && LabelWriter.read(root)
          .isEmpty() && System.nanoTime() - deadline < 0) {
        SandboxedPayloadRows.pause(Duration.ofMillis(20));
      }
    }
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.toRealPath()
        .resolve(name));
  }
}
