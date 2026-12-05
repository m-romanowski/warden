package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorPatternAgreementEnforcementTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);

  @ParameterizedTest
  @CsvSource({
      "**/*.log, /tmp/agreement.log",
      "**/*.log, /app.log",
      "/**/*.log, /tmp/agreement.log",
      "/tmp/a?c, /tmp/abc",
      "/tmp/a?c, /tmp/aąc",
      "/tmp/a??c, /tmp/aąc",
      "/tmp/*, /tmp/plain",
      "/tmp/*, /tmp/nested/deeper"
  })
  void agreesWithTheKernelAboutWhatTheClauseMatches(String pattern, String candidate) throws IOException {
    Path named = Path.of(candidate);
    boolean wardenSaysItMatches = PatternCoverage.covers(RulePath.glob(pattern), named);
    Path base = fixture();
    Path root = Files.createDirectories(base.resolve("ws"));
    String command = "echo covered > " + candidate + " 2>&1; echo CREATE_EXIT:$?;"
        + " echo marker > " + root.resolve("control") + " 2>&1; echo CONTROL_EXIT:$?";
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.allow(RulePath.glob(pattern), "the pattern under test",
            AccessKind.READ, AccessKind.WRITE)
    );

    String output = run(root, command, rules);

    assertThat(output)
        .contains("CONTROL_EXIT:0");
    assertThat(output)
        .containsPattern(wardenSaysItMatches ? "CREATE_EXIT:0" : "CREATE_EXIT:[1-9]");
  }

  private static Path fixture() throws IOException {
    Path base = Path.of(System.getProperty("user.dir"), "build", "tmp", "pattern-agreement");
    deleteRecursively(base);
    Files.createDirectories(base);
    return base.toRealPath();
  }

  private static void deleteRecursively(Path path) throws IOException {
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    try (Stream<Path> entries = Files.walk(path)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  private static String run(Path root, String command, List<FilesystemRule> rules) throws IOException {
    Path logFile = Files.createTempFile("pattern-agreement-", ".log");
    var builder = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(root)
        .logFile(logFile.toFile());
    for (FilesystemRule rule : rules) {
      builder = builder.filesystemRule(rule);
    }
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    try {
      try (SandboxedProcess process = launcher.launch(builder.build())) {
        process.waitFor(LAUNCH_TIMEOUT);
      }
      return Files.readString(logFile);
    } finally {
      Files.deleteIfExists(logFile);
    }
  }
}
