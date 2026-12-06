package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

final class PayloadPtyTestSupport {
  private PayloadPtyTestSupport() {}

  static void prepare(Path root) throws Exception {
    for (String resource : List.of("payload-pty-probe.c", "pty-capability-probe.c", "pty_audit_support.py",
        "pty-lifetime-audit.py", "embedded-runner.py",
        "linux-terminal-runner.py", "terminal-harness.py", "other-terminal-harness.py")) {
      try (var input = PayloadPtyTestSupport.class.getResourceAsStream("/unix-sockets/" + resource)) {
        Files.copy(input, root.resolve(resource));
      }
    }
    for (String name : List.of("payload-pty-probe", "pty-capability-probe")) {
      SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/cc", "-Wall", "-Wextra", "-o",
          root.resolve(name)
              .toString(), root.resolve(name + ".c")
              .toString()));
      assertThat(result.exitCode())
          .isZero();
    }
    Files.writeString(root.resolve("document"), "WARDEN_PTY_DOCUMENT\n" + "terminal row\n".repeat(100));
    Files.writeString(root.resolve("pty-holders.json"), "");
  }

  static List<String> launch(Path root, String mode, boolean ownPty, String scenario, List<String> payload) {
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-Dwarden.test.backendScenario=" + scenario,
        "--enable-native-access=ALL-UNNAMED",
        "-cp", System.getProperty("java.class.path"),
        PayloadPtyMain.class.getName(), root.toString(), mode, Boolean.toString(ownPty)));
    command.addAll(payload);
    if (mode.equals("INHERIT") && macOs()) {
      List<String> terminal = new ArrayList<>(List.of(python(), "-I", root.resolve("terminal-harness.py")
          .toString(), root.toString(), scenario));
      terminal.addAll(command);
      return terminal;
    }
    return command;
  }

  static List<String> harness(Path root, String name, List<String> arguments, List<String> command) {
    List<String> result = new ArrayList<>(List.of(python(), "-I", root.resolve(name)
        .toString(), root.toString()));
    result.addAll(arguments);
    result.addAll(command);
    return result;
  }

  static String output(Path root, SandboxExecResult result) throws Exception {
    StringBuilder output = new StringBuilder(result.output());
    for (String name : List.of("payload.log", "backend.log", "pty-output", "lifetime-result.json")) {
      if (Files.exists(root.resolve(name))) {
        output.append('\n')
            .append(name)
            .append('\n')
            .append(Files.readString(root.resolve(name)));
      }
    }
    System.out.println(output);
    return output.toString();
  }

  static void closed(Path root, SandboxExecResult result, String output) {
    assertThat(result.exitCode())
        .isZero();
    assertThat(root.resolve("closed"))
        .exists();
  }

  static void modes(Path root, String mode) throws Exception {
    if (mode.equals("INHERIT")) {
      assertThat(Files.readString(root.resolve("after")))
          .isEqualTo(Files.readString(root.resolve("before")));
    } else if (mode.equals("EMBEDDED") && macOs()) {
      assertThat(Files.readString(root.resolve("embedded-after")))
          .isEqualTo(Files.readString(root.resolve("embedded-before")));
    } else if (mode.equals("EMBEDDED")) {
      assertThat(Files.readString(root.resolve("modes-equal")))
          .isEqualTo("True");
    }
  }

  static String linuxState() throws Exception {
    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/bin/cat",
        "/sys/kernel/security/apparmor/profiles"));
    assertThat(result.exitCode())
        .isZero();
    try (var entries = Files.list(Path.of("/var/lib/warden/sessions"))) {
      return result.output()
          .lines()
          .filter(line -> line.contains("warden-"))
          .sorted()
          .toList() + "\n" + entries.map(path -> path.getFileName()
          .toString())
          .sorted()
          .toList();
    }
  }

  static String python() {
    return macOs() ? "/opt/homebrew/bin/python3" : "/usr/bin/python3";
  }

  static boolean macOs() {
    return System.getProperty("os.name")
        .startsWith("Mac");
  }
}
