package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class LinuxRealTuiEnforcementTest {
  @ParameterizedTest
  @ValueSource(strings = {"direct", "shell"})
  void openCodeReadsInterruptsResizesSuspendsAndResumesThroughThePublicPty(String workflow) throws Exception {
    exerciseApplication("opencode", workflow);
  }

  @Test
  void openCodeReadsInterruptsResizesAndExitsWithoutShell() throws Exception {
    exerciseApplication("opencode", "direct-io");
  }

  @Test
  void openCodeIsNotStoppedAndKeepsTheForegroundAfterTheSuspendKeyInTheOrphanedControlGroup() throws Exception {
    exerciseApplication("opencode", "orphan-control");
  }

  @ParameterizedTest
  @ValueSource(strings = {"direct", "shell"})
  void claudeReadsInterruptsResizesSuspendsAndResumesThroughThePublicPty(String workflow) throws Exception {
    exerciseApplication("claude", workflow);
  }

  private void exerciseApplication(String application, String workflow) throws Exception {
    Path executable = executable(application);
    Path parent = Path.of("build", "real-tui-audits")
        .toAbsolutePath();
    Files.createDirectories(parent);
    Path root = Files.createTempDirectory(parent, application + "-" + workflow + "-");
    String initialState = PayloadPtyTestSupport.linuxState();
    try {
      Path versionDirectory = Files.createDirectory(root.resolve("version"));
      Files.createDirectory(versionDirectory.resolve("home"));
      SandboxExecResult version = runIsolated(List.of(executable.toString(), "--version"), versionDirectory);
      Files.writeString(root.resolve("application-version.txt"), version.output());
      assertThat(Map.of("exit", version.exitCode(), "output", version.output()))
          .containsEntry("exit", 0);
      var assertions = new SoftAssertions();
      List<String> roles = workflow.equals("orphan-control") ? List.of("control") : List.of("control", "sandbox");
      for (String role : roles) {
        Path directory = prepare(root.resolve(role), application, executable);
        var command = new ArrayList<String>();
        if (role.equals("control")) {
          command.addAll(List.of("/usr/bin/python3", "-I", directory.resolve("linux-real-tui-runner.py")
              .toString(), directory.toString(), workflow, "control"));
        } else {
          command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
              .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
              LinuxTerminalMain.class.getName(),
              directory.toString(), "EMBEDDED", "real-tui-" + workflow));
        }
        command.addAll(workflow.equals("shell") ? List.of("/bin/bash", "--noprofile", "--norc", "-i")
            : List.of(Files.readString(directory.resolve("application.argv"))
                .split("\0")));
        SandboxExecResult result = runIsolated(command, directory);
        assertions.assertThat(Map.of("exit", result.exitCode(), "output", result.output()))
            .containsEntry("exit", 0);
        if (result.exitCode() != 0) {
          continue;
        }
        String report = Files.readString(directory.resolve("real-tui-result.json"));
        assertions.assertThat(report)
            .contains("\"checks_passed\": true", "raw-screen", "interrupt-input", "resize-output", "exited");
        if (workflow.equals("orphan-control")) {
          assertions.assertThat(report)
              .contains("orphaned-group-stop-discarded", "\"after_suspend_key\"", "\"continue_source\": null", "\"continue_targets\": []")
              .doesNotContain("\"stage\": \"stopped\"", "\"stage\": \"resumed-input\"");
        } else if (workflow.equals("direct-io")) {
          assertions.assertThat(report)
              .contains("after-resize-input");
        } else {
          assertions.assertThat(report)
              .contains("stopped", "resumed-input")
              .contains(workflow.equals("shell") ? "inner shell fg" : role.equals("sandbox")
                  ? "public EmbeddedTerminalControl.resume" : "unconfined control pidfd SIGCONT");
        }
        if (role.equals("sandbox")) {
          assertions.assertThat(directory.resolve("closed"))
              .exists();
          assertions.assertThat(Files.readString(directory.resolve("status")))
              .isEqualTo("Optional[0]");
          if (!workflow.equals("direct-io")) {
            assertions.assertThat(report)
                .contains("jvm-progress-while-stopped");
          }
        }
      }
      assertions.assertAll();
    } finally {
      System.out.println("Real TUI artifacts: " + root);
      if (Files.exists(root.resolve("application-version.txt"))) {
        System.out.println(Files.readString(root.resolve("application-version.txt")));
      }
      for (String role : List.of("control", "sandbox")) {
        for (String name : List.of("boundary-harness.log", "backend.log", "real-tui-result.json", "pty-output")) {
          Path path = root.resolve(role)
              .resolve(name);
          if (Files.exists(path)) {
            System.out.println(role + "/" + name + "\n" + Files.readString(path));
          }
        }
      }
      assertThat(PayloadPtyTestSupport.linuxState())
          .isEqualTo(initialState);
    }
  }

  private Path prepare(Path root, String application, Path executable) throws Exception {
    Files.createDirectory(root);
    for (String name : List.of("home", "config", "cache", "data")) {
      Files.createDirectory(root.resolve(name));
    }
    try (var source = getClass()
        .getResourceAsStream("/unix-sockets/linux-real-tui-runner.py")) {
      Files.copy(source, root.resolve("linux-real-tui-runner.py"));
    }
    Files.writeString(root.resolve("application.argv"), executable + (application.equals("opencode") ? "\0--standalone" : "\0--bare"));
    String variable = "WARDEN_TEST_" + application.toUpperCase(Locale.ROOT) + "_INSTALLATION";
    Path installation = Path.of(System.getenv()
        .getOrDefault(variable, (application.equals("opencode") ? executable : executable.getParent())
            .toString()))
        .toRealPath();
    assertThat(installation.isAbsolute() && (Files.isDirectory(installation) && executable.startsWith(installation)
        || Files.isRegularFile(installation) && executable.equals(installation)))
        .isTrue();
    Files.writeString(root.resolve("application.mount"), installation.toString());
    Files.writeString(root.resolve("ready.regex"), System.getenv()
        .getOrDefault("WARDEN_TEST_" + application.toUpperCase(Locale.ROOT) + "_READY_REGEX", "(?i)" + application));
    return root;
  }

  private static SandboxExecResult runIsolated(List<String> command, Path root) throws Exception {
    Path log = root.resolve("boundary-harness.log");
    var builder = TestProcesses.builder(command)
        .directory(root.toFile())
        .redirectErrorStream(true)
        .redirectOutput(log.toFile());
    String path = System.getenv()
        .getOrDefault("PATH", "/usr/local/bin:/usr/bin:/bin");
    builder.environment()
        .clear();
    builder.environment()
        .putAll(java.util.Map.of("PATH", path, "HOME", root.resolve("home")
            .toString(), "TERM", "xterm-256color",
            "LANG", "C.UTF-8", "PS1", "WARDEN_INNER_PROMPT> ", "HISTFILE", "/dev/null"));
    builder.environment()
        .put("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1");
    builder.environment()
        .put("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL", "1");
    Process process = TestProcesses.startBuilder(builder);
    try {
      boolean finished = process.waitFor(Duration.ofSeconds(70));
      assertThat(finished)
          .isTrue();
      return new SandboxExecResult(process.exitValue(), Files.readString(log));
    } finally {
      if (process.isAlive()) {
        process.destroy();
        if (!process.waitFor(Duration.ofSeconds(5))) {
          process.destroyForcibly();
          process.waitFor(Duration.ofSeconds(1));
        }
      }
    }
  }

  private static Path executable(String application) throws Exception {
    String variable = "WARDEN_TEST_" + application.toUpperCase(Locale.ROOT) + "_EXECUTABLE";
    String supplied = System.getenv(variable);
    if (supplied != null) {
      Path path = Path.of(supplied);
      assertThat(path.isAbsolute() && Files.isRegularFile(path) && Files.isExecutable(path))
          .isTrue();
      return path.toRealPath();
    }
    for (String entry : System.getenv()
        .getOrDefault("PATH", "")
        .split(":")) {
      Path path = Path.of(entry)
          .resolve(application);
      if (path.isAbsolute() && Files.isRegularFile(path) && Files.isExecutable(path)) {
        return path.toRealPath();
      }
    }
    throw new IllegalStateException("Real TUI prerequisite missing: install " + application + " in the assigned guest or set " + variable);
  }
}
