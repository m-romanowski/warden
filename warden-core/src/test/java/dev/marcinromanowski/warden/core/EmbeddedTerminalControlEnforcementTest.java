package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs({OS.MAC, OS.LINUX})
class EmbeddedTerminalControlEnforcementTest {
  @TempDir
  Path temporary;

  @ParameterizedTest
  @CsvSource({"self-tstp,resume", "self-stop,resume", "self-tstp,close", "self-stop,close"})
  void publicStopObservationAndControlLeaveTheJvmItsProxyAndAnotherSessionRunning(String kind, String action) throws Exception {
    String initial = PayloadPtyTestSupport.macOs() ? "" : PayloadPtyTestSupport.linuxState();
    Path root = prepare(temporary.resolve("sandbox"));
    try {
      verifyPublic(root, action, kind);
      assertThat(Files.readString(root.resolve("backend-result.json")))
          .contains("\"jvm_progress\": true", "\"other_session_progress\": true", "\"proxy_status\": 403")
          .contains("\"driver_cont_signals\": 0", "\"passed\": true")
          .contains(action.equals("resume") ? "public EmbeddedTerminalControl.resume" : "public close");
    } finally {
      if (!PayloadPtyTestSupport.macOs()) {
        assertThat(PayloadPtyTestSupport.linuxState())
            .isEqualTo(initial);
      }
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"self-tstp", "self-stop"})
  void anInteractiveShellOwnsJobControlInsideTheEmbeddedPty(String kind) throws Exception {
    String initial = PayloadPtyTestSupport.macOs() ? "" : PayloadPtyTestSupport.linuxState();
    try {
      Path control = prepare(temporary.resolve("control"));
      Files.writeString(control.resolve("shell-command"), String.join("\0", List.of(PayloadPtyTestSupport.python(), "-I",
          control.resolve("embedded-control-probe.py")
              .toString(), control.toString(), kind)));
      SandboxExecResult positive = BoundaryAuditProcess.run(List.of(PayloadPtyTestSupport.python(), "-I",
          control.resolve("embedded-control-backend.py")
              .toString(), control.toString(), "shell", "control",
          "/bin/bash", "--noprofile", "--norc", "-i"), control, Duration.ofSeconds(15));
      assertThat(positive.exitCode())
          .isZero();
      assertThat(Files.readString(control.resolve("backend-result.json")))
          .contains("\"passed\": true", "inner shell fg", "\"driver_cont_signals\": 0");
      Path root = prepare(temporary.resolve("sandbox"));
      verifyPublic(root, "shell", kind);
      assertThat(Files.readString(root.resolve("backend-result.json")))
          .contains("\"passed\": true", "inner shell fg", "\"driver_cont_signals\": 0");
    } finally {
      if (!PayloadPtyTestSupport.macOs()) {
        assertThat(PayloadPtyTestSupport.linuxState())
            .isEqualTo(initial);
      }
    }
  }

  private static void verifyPublic(Path root, String action, String kind) throws Exception {
    var command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        EmbeddedControlMain.class.getName(), root.toString(), action, kind);
    SandboxExecResult result = BoundaryAuditProcess.run(command, root, Duration.ofSeconds(25));
    for (String name : List.of("boundary-harness.log", "backend.log", "backend-result.json", "events")) {
      if (Files.exists(root.resolve(name))) {
        System.out.println(name + "\n" + Files.readString(root.resolve(name)));
      }
    }
    assertThat(result.exitCode())
        .isZero();
    if (action.equals("close")) {
      SandboxTimeouts limits = SandboxTimeouts.defaults();
      long budget = limits.privilegedCommand()
          .plus(limits.privilegedOutputDrain())
          .plusMillis(600)
          .toMillis();
      assertThat(Long.parseLong(Files.readString(root.resolve("close-millis"))))
          .isLessThan(budget);
    }
    assertThat(root.resolve("closed"))
        .exists();
    assertThat(Files.readString(root.resolve("resume-after-close")))
        .isEqualTo("refused");
  }

  private Path prepare(Path root) throws Exception {
    Files.createDirectory(root);
    for (String name : List.of("embedded-control-probe.py", "embedded-control-backend.py")) {
      try (var source = getClass()
          .getResourceAsStream("/unix-sockets/" + name)) {
        Files.copy(source, root.resolve(name));
      }
    }
    return root;
  }
}
