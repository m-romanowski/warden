package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class LinuxTerminalEnforcementTest {
  @TempDir
  Path temporary;

  @ParameterizedTest
  @CsvSource({
      "NONE,false", "NONE,true",
      "INHERIT,false", "INHERIT,true",
      "EMBEDDED-read,false", "EMBEDDED-read,true",
      "EMBEDDED-interrupt,false", "EMBEDDED-interrupt,true",
      "EMBEDDED-quit,false", "EMBEDDED-quit,true",
      "EMBEDDED-suspend,false", "EMBEDDED-suspend,true",
      "EMBEDDED-resize,false", "EMBEDDED-resize,true",
      "EMBEDDED-vim,false", "EMBEDDED-vim,true",
      "EMBEDDED-less,false", "EMBEDDED-less,true",
      "EMBEDDED-close,false", "EMBEDDED-close,true",
      "EMBEDDED-quick-exit,false", "EMBEDDED-quick-exit,true"
  })
  void thePublicTerminalContractIsHeldByTheLinuxLauncher(String selection, boolean ownPty) throws Exception {
    final String terminalMode = selection.startsWith("EMBEDDED-") ? "EMBEDDED" : selection;
    final String scenario = selection.startsWith("EMBEDDED-") ? selection.substring(9) : "headless";
    copy("linux-terminal-probe.py");
    copy("linux-terminal-runner.py");
    Files.writeString(temporary.resolve("document"), "terminal row\n".repeat(100));
    final String before = loadedSessions();
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "-Dwarden.test.payloadPty=" + ownPty, "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        LinuxTerminalMain.class.getName(), temporary.toString(), terminalMode,
        scenario));
    if (scenario.equals("vim")) {
      command.addAll(List.of("/usr/bin/vim", "-u", "NONE", "-i", "NONE", "-n", "document"));
    } else if (scenario.equals("less")) {
      command.addAll(List.of("/usr/bin/less", "-+F", "document"));
    } else if (scenario.equals("quick-exit")) {
      command.add("/usr/bin/true");
    } else {
      command.addAll(List.of("/usr/bin/python3", "-I", temporary.resolve("linux-terminal-probe.py")
          .toString(),
          temporary.toString(), scenario));
    }
    if (!terminalMode.equals("EMBEDDED")) {
      var outer = new ArrayList<>(List.of("/usr/bin/python3", "-I",
          temporary.resolve("linux-terminal-runner.py")
          .toString(), temporary.toString(), scenario, "launcher"));
      outer.addAll(command);
      command = outer;
    }
    SandboxExecResult result = TestProcesses.run(command);
    System.out.println(selection + "\n" + result.output());
    for (String name : List.of("backend.log", "pty-output", "events", "status", "terminal-modes.json",
        "observed-descendants", "pty-root.json")) {
      if (Files.exists(temporary.resolve(name))) {
        System.out.println(name + "\n" + Files.readString(temporary.resolve(name)));
      }
    }
    assertThat(loadedSessions())
        .isEqualTo(before);
    if (terminalMode.equals("INHERIT")) {
      assertThat(result.exitCode())
          .isNotZero();
      assertThat(Files.readString(temporary.resolve("pty-output")))
          .contains("Linux INHERIT", "Ctrl-C");
      assertThat(temporary.resolve("events"))
          .doesNotExist();
      assertThat(Files.readString(temporary.resolve("launcher-has-terminal")))
          .isEqualTo("true");
      return;
    }
    assertThat(result.exitCode())
        .isZero();
    assertThat(temporary.resolve("closed"))
        .exists();
    if (terminalMode.equals("NONE")) {
      assertThat(Files.readString(temporary.resolve("launcher-has-terminal")))
          .isEqualTo("true");
      assertThat(temporary.resolve("headless-jvm-progress"))
          .exists();
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("false, false, false", "NO_TTY", "LAUNCH_TTY_REFUSED");
    } else {
      assertThat(Files.readString(temporary.resolve("launcher-has-terminal")))
          .isEqualTo("false");
      assertThat(result.output())
          .doesNotContain("Full thread dump");
      if (!scenario.equals("close")) {
        assertThat(Files.readString(temporary.resolve("status")))
            .isEqualTo(scenario.equals("interrupt") ? "Optional[130]" : scenario.equals("quit") ? "Optional[131]" : "Optional[0]");
      }
      if (List.of("vim", "less")
          .contains(scenario)) {
        assertThat(Files.readString(temporary.resolve("pty-output")))
            .contains("document");
        assertThat(Files.readString(temporary.resolve("modes-equal")))
            .isEqualTo("True");
      } else if (!scenario.equals("quick-exit")) {
        assertThat(Files.readString(temporary.resolve("events")))
            .contains("true, true, true");
        if (scenario.equals("suspend")) {
          assertThat(temporary.resolve("embedded-jvm-progress"))
              .exists();
        }
        if (scenario.equals("resize")) {
          assertThat(Files.readString(temporary.resolve("events")))
              .contains("WINCH", "117", "43");
        }
        if (List.of("read", "close")
            .contains(scenario)) {
          assertThat(Files.readString(temporary.resolve("modes-equal")))
              .isEqualTo("False");
        }
      }
    }
  }

  private String loadedSessions() throws Exception {
    SandboxExecResult profiles = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/bin/cat",
        "/sys/kernel/security/apparmor/profiles"));
    assertThat(profiles.exitCode())
        .isZero();
    try (var entries = Files.list(Path.of("/var/lib/warden/sessions"))) {
      List<String> profileNames = profiles.output()
          .lines()
          .filter(line -> line.contains("warden-"))
          .sorted()
          .toList();
      List<String> directoryNames = entries.map(path -> path.getFileName()
          .toString())
          .sorted()
          .toList();
      return profileNames + "\n" + directoryNames;
    }
  }

  private void copy(String name) throws Exception {
    try (var source = getClass()
        .getResourceAsStream("/unix-sockets/" + name)) {
      Files.copy(source, temporary.resolve(name));
    }
  }
}
