package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsMonitorHostTest {
  @TempDir
  Path temporary;

  @Test
  void theStartupDeadlineRestoresTheInheritedIgnoredAlarmBeforePayloadExec() throws Exception {
    Path output = temporary.resolve("alarm.log");
    var builder = TestProcesses.builder(List.of("/usr/bin/perl", "-e", "print($SIG{ALRM} // 'DEFAULT')"))
        .redirectErrorStream(true)
        .redirectOutput(output.toFile());
    Process process = MacOsSessionControl.start(builder, Files.createDirectory(temporary.resolve("ws-alarm")),
        Duration.ofSeconds(3), prepared -> {
          var command = new java.util.ArrayList<>(List.of("/usr/bin/perl", "-e",
              "$SIG{ALRM}='IGNORE'; exec {$ARGV[0]} @ARGV; die $!;", "--"));
          command.addAll(prepared.command());
          prepared.command(command);
          return TestProcesses.startBuilder(prepared);
        });
    try {
      assertThat(process.waitFor(Duration.ofSeconds(3)))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
      assertThat(Files.readString(output))
          .isEqualTo("IGNORE");
    } finally {
      SessionProcessTermination.stop(process, Duration.ofMillis(20));
    }
  }

  @Test
  void terminalBindingsLeavePayloadArgumentsAfterTheProfilePrefixUnchanged() throws Exception {
    Path output = temporary.resolve("parameter-output");
    var builder = TestProcesses.builder(List.of("/bin/echo", "-D", "WARDEN_TTY_0=/dev/null",
        "-D", "WARDEN_TTY_1=/dev/null", "-D", "WARDEN_TTY_2=/dev/null", "-D", "WARDEN_EXISTING_TTYS=^$",
        "-f", "unused", "WARDEN_TTY_0=/dev/null", "WARDEN_EXISTING_TTYS=^$"))
        .redirectErrorStream(true)
        .redirectOutput(output.toFile());
    Process process = MacOsSessionControl.start(builder, Files.createDirectories(temporary.resolve("ws-parameters")),
        Duration.ofSeconds(3), TestProcesses::startBuilder);
    try {
      assertThat(process.waitFor(3, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
      assertThat(Files.readString(output))
          .startsWith("-D WARDEN_TTY_0=/dev/null ")
          .endsWith("unused WARDEN_TTY_0=/dev/null WARDEN_EXISTING_TTYS=^$\n");
    } finally {
      SessionProcessTermination.stop(process, Duration.ofMillis(20));
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"NONE", "INHERIT"})
  void unexpectedTerminalOpenFailuresRefuseInsteadOfFallingBackToHeadless(String mode) throws Exception {
    Path module = temporary.resolve("TerminalRefusal.pm");
    Path marker = temporary.resolve("payload-executed");
    Files.writeString(module,
        "BEGIN { *CORE::GLOBAL::open = sub (*;$@) { if (@_ == 3 && $_[2] eq '/dev/tty') "
            + "{ $! = 13; return 0; } return CORE::open($_[0], $_[1], $_[2]); }; }\n1;\n");
    var builder = TestProcesses.builder(List.of("/usr/bin/touch", marker.toString()))
        .redirectErrorStream(true)
        .redirectOutput(temporary.resolve("terminal-refusal.log")
        .toFile());
    MacOsMonitorStarter starter = prepared -> {
      var command = new java.util.ArrayList<>(prepared.command());
      String directory = "\"" + temporary.toString()
          .replace("\\", "\\\\")
          .replace("\"", "\\\"") + "\"";
      command.set(2, command.get(2)
          .replace(" -C0 -e ", " -C0 -I " + directory + " -MTerminalRefusal -e "));
      prepared.command(command);
      return TestProcesses.startBuilder(prepared);
    };
    if (mode.equals("INHERIT")) {
      assertThatThrownBy(() -> MacOsSessionControl.start(builder, Files.createDirectories(temporary.resolve("ws-refusal")),
          Duration.ofSeconds(3), starter, TerminalMode.INHERIT))
          .hasMessageContaining("requires a controlling terminal", "Permission denied");
      assertThat(marker)
          .doesNotExist();
    } else {
      Process process = MacOsSessionControl.start(builder, Files.createDirectories(temporary.resolve("ws-none")),
          Duration.ofSeconds(3), starter, TerminalMode.NONE);
      try {
        assertThat(process.waitFor(3, TimeUnit.SECONDS))
            .isTrue();
        assertThat(process.exitValue())
            .isZero();
        assertThat(marker)
            .exists();
      } finally {
        SessionProcessTermination.stop(process, Duration.ofMillis(20));
      }
    }
  }

  @Test
  void initialLibraryPathsCannotReplaceTheMonitorsSystemPosixModule() throws Exception {
    Path site = Files.createDirectory(temporary.resolve("site"));
    Path marker = temporary.resolve("site-module-ran");
    String perlPath = marker.toString()
        .replace("\\", "\\\\")
        .replace("'", "\\'");
    Files.writeString(site.resolve("POSIX.pm"), "BEGIN { open(my $out, '>', '" + perlPath
        + "') or die $!; print $out 'SITE_MODULE_EXECUTED'; close($out); die 'SITE_MODULE_EXECUTED'; }\n1;\n");
    assertThat(TestProcesses.run(List.of("/usr/bin/perl", "-I", site.toString(), "-MPOSIX", "-e", "exit 0"))
        .output())
        .contains("SITE_MODULE_EXECUTED");
    assertThat(marker)
        .exists();
    Files.delete(marker);
    Process process = MacOsSessionControl.start(TestProcesses.builder(List.of("/usr/bin/true")),
        Files.createDirectories(temporary.resolve("ws-site")), Duration.ofSeconds(3), builder -> {
          var command = new java.util.ArrayList<>(builder.command());
          String argument = "\"" + site.toString()
              .replace("\\", "\\\\")
              .replace("\"", "\\\"") + "\"";
          command.set(2, command.get(2)
              .replace(" -C0 -e ", " -C0 -I " + argument + " -e "));
          builder.command(command);
          return TestProcesses.startBuilder(builder);
        });
    try {
      assertThat(process.waitFor(3, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
      assertThat(marker)
          .doesNotExist();
    } finally {
      SessionProcessTermination.stop(process, Duration.ofMillis(20));
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"INT", "QUIT", "TERM"})
  void terminalSignalsDoNotKillTheIndependentMonitor(String signal) throws Exception {
    AtomicReference<Process> monitor = new AtomicReference<>();
    Process process = MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/sleep", "30")),
        Files.createDirectories(temporary.resolve("ws-signals")), Duration.ofSeconds(3), builder -> {
          Process started = TestProcesses.startBuilder(builder);
          monitor.set(started);
          return started;
        });
    try {
      assertThat(TestProcesses.run(List.of("/bin/kill", "-" + signal, Long.toString(monitor.get()
          .pid())))
          .exitCode())
          .isZero();
      assertThat(monitor.get()
          .waitFor(30, TimeUnit.MILLISECONDS))
          .isFalse();
      assertThat(process.isAlive())
          .isTrue();
    } finally {
      SessionProcessTermination.stop(process, Duration.ofMillis(20));
    }
  }

  @Test
  void launchNeedsNoModuleBeyondTheBaseOneToReachItsFirstKernelTool() throws Exception {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "--limit-modules", "java.base", "-Dwarden.processStart=refuse",
        "--enable-native-access=ALL-UNNAMED",
        "-cp", System.getProperty("java.class.path"),
        SessionSocketTerminalMain.class.getName(), temporary.toString(), "none", "/usr/bin/true");
    SandboxExecResult result = TestProcesses.run(command);
    assertThat(result.output())
        .contains("forbids OsSandboxedProcessLauncher starting sandbox-exec")
        .doesNotContain("NoClassDefFoundError", "jdk.security.auth");
    assertThat(result.exitCode())
        .isNotZero();
  }

  @Test
  void deadMonitorsLeavePublicWaitAndExitStatusReadable() throws Exception {
    AtomicReference<Process> monitor = new AtomicReference<>();
    Process process = MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/sleep", "30")),
        Files.createDirectories(temporary.resolve("ws-host")), Duration.ofSeconds(3), builder -> {
          Process started = TestProcesses.startBuilder(builder);
          monitor.set(started);
          return started;
        });
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketDirectory.create(temporary.toRealPath(), _ -> {});
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    var sandbox = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(20)));
    try {
      monitor.get()
          .destroyForcibly();
      assertThat(monitor.get()
          .waitFor(3, TimeUnit.SECONDS))
          .isTrue();
      assertThat(sandbox.waitFor(Duration.ofMillis(20)))
          .isFalse();
      assertThat(sandbox.isAlive())
          .isTrue();
      assertThat(sandbox.exitCode())
          .isEmpty();
      sandbox.destroyForcibly();
      assertThat(sandbox.waitFor(Duration.ofSeconds(3)))
          .isTrue();
      assertThat(sandbox.exitCode())
          .isEmpty();
      assertThatThrownBy(sandbox::close)
          .hasMessageContaining("monitor");
      assertThat(profile)
          .doesNotExist();
      assertThat(directory.path())
          .doesNotExist();
    } finally {
      process.destroyForcibly();
      try {
        sandbox.close();
      } catch (RuntimeException ignored) {
        proxy.close();
      }
    }
  }
}
