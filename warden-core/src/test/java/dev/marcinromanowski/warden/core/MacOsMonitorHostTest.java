package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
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
  private static final int INHERITED = 37;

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
  void theMonitorClosesEveryDescriptorAboveTwoItInheritedBeforeThePayloadStarts() throws Exception {
    String passesDescriptor = "open(my $source, '<', '/dev/null') or die $!; POSIX::dup2(fileno($source), " + INHERITED
        + ") == " + INHERITED + " or die $!; exec {$ARGV[0]} @ARGV; die $!;";
    Path gate = temporary.resolve("gate");
    Path output = temporary.resolve("inherited.log");
    var builder = TestProcesses.builder(probe(gate))
        .redirectErrorStream(true)
        .redirectOutput(output.toFile());
    AtomicReference<Process> monitor = new AtomicReference<>();
    Process process = MacOsSessionControl.start(builder, Files.createDirectory(temporary.resolve("ws-inherited")),
        Duration.ofSeconds(3), prepared -> {
          var command = new java.util.ArrayList<>(List.of("/usr/bin/perl", "-MPOSIX", "-e", passesDescriptor, "--"));
          command.addAll(prepared.command());
          prepared.command(command);
          Process started = TestProcesses.startBuilder(prepared);
          monitor.set(started);
          return started;
        });
    String payloadSaw;
    String monitorHolds;
    try {
      payloadSaw = awaitWritten(output);
      monitorHolds = descriptorOf(monitor.get(), INHERITED);
      Files.createFile(gate);
      assertThat(process.waitFor(Duration.ofSeconds(3)))
          .isTrue();
    } finally {
      SessionProcessTermination.stop(process, Duration.ofMillis(20));
    }
    Path controlGate = temporary.resolve("control-gate");
    Path controlOutput = temporary.resolve("control.log");
    List<String> direct = new java.util.ArrayList<>(List.of("/usr/bin/perl", "-MPOSIX", "-e", passesDescriptor, "--"));
    direct.addAll(probe(controlGate));
    Process control = TestProcesses.startLogging(direct, controlOutput);
    String controlSaw;
    String controlHolds;
    try {
      controlSaw = awaitWritten(controlOutput);
      controlHolds = descriptorOf(control, INHERITED);
    } finally {
      Files.createFile(controlGate);
      control.waitFor(3, TimeUnit.SECONDS);
    }

    assertThat(controlSaw)
        .isEqualTo("OPEN");
    assertThat(payloadSaw)
        .isEqualTo("CLOSED");
    assertThat(monitorHolds)
        .isEmpty();
    assertThat(controlHolds)
        .isEqualTo("f" + INHERITED);
  }

  private static List<String> probe(Path gate) {
    return List.of("/usr/bin/perl", "-e", "print(open(my $held, '<&=', " + INHERITED + ") ? 'OPEN' : 'CLOSED');"
        + " close(STDOUT); select(undef, undef, undef, 0.02) until -e $ARGV[0];", gate.toString());
  }

  private static String awaitWritten(Path output) throws IOException {
    long deadline = System.nanoTime() + Duration.ofSeconds(3)
        .toNanos();
    while (!Files.exists(output) || Files.size(output) == 0) {
      assertThat(System.nanoTime() - deadline)
          .isNegative();
      Thread.onSpinWait();
    }
    return Files.readString(output);
  }

  private static String descriptorOf(Process process, int descriptor) throws IOException {
    assertThat(process.pid())
        .isGreaterThan(1);
    return TestProcesses.run(List.of("/usr/sbin/lsof", "-a", "-p", Long.toString(process.pid()), "-d", Integer.toString(descriptor),
            "-F", "f"))
        .output()
        .lines()
        .filter(line -> line.startsWith("f"))
        .findFirst()
        .orElse("");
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
  void deadMonitorsLeavePublicWaitAndExitStatusReadableAndTheCloseReportsTheStopAsaLine() throws Exception {
    AtomicReference<Process> monitor = new AtomicReference<>();
    List<String> lines = new CopyOnWriteArrayList<>();
    final List<LiveThread> before = WardenThreads.live();
    Process process = MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/sleep", "30")),
        Files.createDirectories(temporary.resolve("ws-host")), Duration.ofSeconds(3), builder -> {
          Process started = TestProcesses.startBuilder(builder);
          monitor.set(started);
          return started;
        });
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketDirectory.create(temporary.toRealPath(), _ -> {});
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMillis(20));
    SessionOutbox outbox = SessionOutbox.handedOver(lines::add, timeouts);
    OsSandboxedProcess sandbox = TestSessions.inDirectory(directory.path(), process, TestReservations.unbudgeted(proxy), profile,
        outbox, timeouts, TestHostTools.netstatQueries(timeouts));
    RecordFlockProbe lease = null;
    try {
      lease = RecordFlockProbe.on(directory.path());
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
      final String duringTheSession = lease.ownerLock();
      sandbox.close();
      assertThat(lines)
          .filteredOn(line -> line.startsWith("the stop of macOS session "))
          .singleElement()
          .satisfies(line -> assertThat(line)
              .contains("failed, and its end was confirmed", "monitor"));
      assertThat(profile)
          .doesNotExist();
      assertThat(directory.path())
          .doesNotExist();
      assertThat(duringTheSession)
          .isEqualTo("held");
      assertThat(lease.ownerLock())
          .isEqualTo("free");
      assertThat(outbox.awaitDrained(Duration.ofSeconds(10)))
          .isTrue();
      assertThat(WardenThreads.leftSince(before, Duration.ofSeconds(10)))
          .isEmpty();
    } finally {
      if (lease != null) {
        lease.close();
      }
      process.destroyForcibly();
      try {
        sandbox.close();
      } catch (RuntimeException ignored) {
        proxy.close();
      }
    }
  }
}
