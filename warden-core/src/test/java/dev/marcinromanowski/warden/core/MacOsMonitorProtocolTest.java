package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsMonitorProtocolTest {
  @TempDir
  Path temporary;

  @Test
  void staleTerminalRepliesCannotSatisfyAnotherStateQuery() throws Exception {
    MacOsSessionProcess process = startFixture("embedded-terminal-stale");
    try {
      var terminal = process.embeddedTerminalControl()
          .orElseThrow();
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.STOPPED);
      terminal.resume();
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.RUNNING);
    } finally {
      process.finish();
    }
  }

  @Test
  void terminalTimeoutAndItsLateReplyCannotPoisonGroupSignalsOrLaterQueries() throws Exception {
    MacOsSessionProcess process = startFixture("embedded-terminal-timeout");
    try {
      var terminal = process.embeddedTerminalControl()
          .orElseThrow();
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.UNAVAILABLE);
      assertThat(process.signalGroup("-0"))
          .isTrue();
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.STOPPED);
    } finally {
      process.finish();
    }
  }

  @Test
  void embeddedStateAndResumeUseTheMonitorProtocolAndDoNotInventAnAcknowledgedState() throws Exception {
    MacOsSessionProcess process = startFixture("embedded-terminal");
    var terminal = process.embeddedTerminalControl()
        .orElseThrow();
    try {
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.STOPPED);
      terminal.resume();
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.RUNNING);
    } finally {
      process.finish();
    }
    assertThat(process.waitFor(3, TimeUnit.SECONDS))
        .isTrue();
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
    assertThatThrownBy(terminal::resume)
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void unavailableEmbeddedStateDoesNotBecomeRunningAndResumeReportsTheRefusal() throws Exception {
    MacOsSessionProcess process = startFixture("embedded-terminal-error");
    var terminal = process.embeddedTerminalControl()
        .orElseThrow();
    try {
      assertThat(terminal.state())
          .isEqualTo(EmbeddedTerminalState.UNAVAILABLE);
      assertThatThrownBy(terminal::resume)
          .hasMessageContaining("terminal observation unavailable");
    } finally {
      process.finish();
    }
  }

  @Test
  void processTreeViewsExcludeIdentifiedHelpersEvenWhenTheyArePayloadChildren() throws Exception {
    MacOsSessionProcess process = startFixture("helpers");
    try {
      assertThat(process.toHandle().children().count())
          .isEqualTo(1);
      assertThat(process.children().count())
          .isZero();
      assertThat(process.descendants().count())
          .isZero();
      assertThat(process.payloadDescendants())
          .isEmpty();
    } finally {
      process.finish();
    }
  }

  @Test
  void anEndedMonitorNeverAcceptsAnotherGroupSignal() throws Exception {
    MacOsSessionProcess process = startFixture("clean");
    try (var paths = Files.list(temporary)) {
      assertThat(paths.map(path -> path.getFileName()
          .toString())
          .filter(name -> name.endsWith("-in") || name.endsWith("-out")))
          .isEmpty();
    }
    process.finish();
    assertThat(process.waitFor(200, TimeUnit.MILLISECONDS))
        .isTrue();
    assertThat(process.isAlive())
        .isFalse();
    assertThat(process.signalGroup("-KILL"))
        .isFalse();
    assertThat(process.signalGroup("-0"))
        .isFalse();
  }

  @Test
  void embeddedKillToleratesMonitorEofAndKeepsTheBackendExitStatus() throws Exception {
    MacOsSessionProcess process = startFixture("embedded-kill");
    try {
      assertThat(process.signalGroup("-KILL"))
          .isFalse();
      assertThat(process.waitFor(3, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
    } finally {
      process.destroyForcibly();
      assertThatThrownBy(process::finish)
          .hasMessageContaining("monitor");
    }
  }

  @ParameterizedTest
  @CsvSource({"closed-signal, -0", "closed-signal, -TERM", "closed-signal, -KILL",
      "embedded-closed-signal, -0", "embedded-closed-signal, -TERM", "embedded-closed-signal, -KILL"})
  void cleanupAcknowledgedWhileAwaitingTheSignalReplyEndsTheGroup(String mode, String signal) throws Exception {
    MacOsSessionProcess process = startFixture(mode);
    try {
      assertThat(process.signalGroup(signal))
          .isFalse();
      assertThat(process.waitFor(3, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
      assertThat(process.signalGroup("-0"))
          .isFalse();
      assertThat(process.signalGroup("-KILL"))
          .isFalse();
    } finally {
      process.finish();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"no-ack-signal", "embedded-no-ack-signal"})
  void eofWithoutCleanupAcknowledgementStillRefusesTheGroupProbeAndClose(String mode) throws Exception {
    MacOsSessionProcess process = startFixture(mode);
    try {
      assertThatThrownBy(() -> process.signalGroup("-0"))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("process-group step refused: EOF");
      assertThatThrownBy(process::finish)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("without acknowledging");
    } finally {
      process.destroyForcibly();
      process.finish();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"error-signal", "embedded-error-signal"})
  void monitorErrorsBeforeCleanupAcknowledgementStillRefuseTheSignalAndClose(String mode) throws Exception {
    MacOsSessionProcess process = startFixture(mode);
    try {
      assertThatThrownBy(() -> process.signalGroup("-0"))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("fixture monitor refusal");
      assertThatThrownBy(process::finish)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("fixture monitor refusal");
    } finally {
      process.destroyForcibly();
      process.finish();
    }
  }

  @Test
  void monitorNoticeReachesTheDiagnosticsAndRefusesNeitherTheNextGroupSignalNorTheClose() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    MacOsSessionProcess process = startFixture("notice", MonitorEnrollment.of(_ -> {}, reported::add));
    try {
      assertThat(process.signalGroup("-0"))
          .isTrue();
      assertThatCode(process::finish)
          .doesNotThrowAnyException();
      assertThat(reported)
          .containsExactly("macOS session monitor: fixture monitor notice");
    } finally {
      process.destroyForcibly();
      process.finish();
    }
  }

  @Test
  void worldWritableMonitorPipesRefuseBeforePayloadHandover() {
    assertThatThrownBy(() -> startFixture("bad-mode"))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("owner-only FIFO");
  }

  @Test
  void failedMonitorStartNeverCallsTheBackendsProcess() throws Exception {
    Path fixture = temporary.resolve("protocol-monitor.pl");
    try (var source = getClass()
        .getResourceAsStream("/unix-sockets/protocol-monitor.pl")) {
      Files.copy(source, fixture);
    }
    AtomicReference<Process> started = new AtomicReference<>();
    AtomicReference<ConsumersBackend> backend = new AtomicReference<>();
    List<Throwable> thrown = new CopyOnWriteArrayList<>();
    Thread start = Thread.ofPlatform()
        .daemon()
        .start(() -> thrown.add(catchThrowable(() -> MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
            Files.createDirectories(temporary.resolve("ws-protocol")), Duration.ofSeconds(3), prepared -> {
              String endpoint = prepared.command()
                  .get(3);
              prepared.command(List.of("/usr/bin/perl", fixture.toString(), endpoint, "bad-mode"));
              started.set(TestProcesses.startBuilder(prepared));
              backend.set(new ConsumersBackend(started.get()));
              TerminalBackendProcess monitor = new TerminalBackendProcess(backend.get());
              backend.get()
                  .blockFromNowOn();
              return monitor;
            }, TerminalMode.NONE, _ -> {}, _ -> BackendExit.of(started.get())))));
    try {
      assertThat(start.join(Duration.ofSeconds(20)))
          .isTrue();
      assertThat(thrown)
          .singleElement()
          .isInstanceOf(SandboxEstablishmentException.class);
      assertThat(backend.get()
          .calls())
          .isEmpty();
      assertThat(started.get()
          .waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      backend.get()
          .unblock();
      started.get()
          .destroyForcibly();
    }
  }

  @Test
  void failedMonitorStartWhoseExitReadThrowsAnErrorStillStopsTheMonitor() throws Exception {
    AtomicReference<Process> started = new AtomicReference<>();
    AtomicReference<ConsumersBackend> backend = new AtomicReference<>();
    List<Throwable> thrown = new CopyOnWriteArrayList<>();
    Thread start = Thread.ofPlatform()
        .daemon()
        .start(() -> thrown.add(catchThrowable(() -> MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
            Files.createDirectories(temporary.resolve("ws-unread")), Duration.ofSeconds(3), prepared -> {
              prepared.command(List.of("/bin/sleep", "60"));
              started.set(TestProcesses.startBuilder(prepared));
              backend.set(new ConsumersBackend(started.get()));
              TerminalBackendProcess monitor = new TerminalBackendProcess(backend.get());
              backend.get()
                  .blockFromNowOn();
              return monitor;
            }, TerminalMode.NONE, _ -> {}, _ -> {
              throw new LinkageError("the exit read could not be linked");
            }))));
    try {
      assertThat(start.join(Duration.ofSeconds(20)))
          .isTrue();
      assertThat(thrown)
          .singleElement()
          .isInstanceOf(SandboxEstablishmentException.class);
      assertThat(started.get()
          .waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      assertThat(backend.get()
          .calls())
          .isEmpty();
    } finally {
      backend.get()
          .unblock();
      started.get()
          .destroyForcibly();
    }
  }

  @Test
  void failedMonitorStartWhoseExitReadIsRefusedAfterItsFirstAnswerStillSignalsTheMonitor() throws Exception {
    CompletableFuture<Process> started = new CompletableFuture<>();
    AtomicReference<RefusedAfterTheFirstRead> access = new AtomicReference<>();
    List<Throwable> thrown = new CopyOnWriteArrayList<>();
    Thread start = Thread.ofPlatform()
        .daemon()
        .start(() -> thrown.add(catchThrowable(() -> MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
            Files.createDirectories(temporary.resolve("ws-refused")), Duration.ofSeconds(3), prepared -> {
              prepared.command(List.of("/bin/sleep", "60"));
              started.complete(TestProcesses.startBuilder(prepared));
              return started.join();
            }, TerminalMode.NONE, _ -> {}, monitor -> {
              access.set(new RefusedAfterTheFirstRead(new MacOsProcessSnapshot(Math.toIntExact(monitor.pid()), 501, 2, 100, 1),
                  signal -> {
                    if (signal == 9) {
                      monitor.destroyForcibly();
                    } else {
                      monitor.destroy();
                    }
                  }));
              return ProcInfoBackendExit.at(monitor.pid(), access.get());
            }))));
    try {
      assertThat(started.get(10, TimeUnit.SECONDS)
          .waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      assertThat(access.get()
          .sent())
          .first()
          .isEqualTo(new SentSignal(new MacOsProcessSnapshot(Math.toIntExact(started.join()
              .pid()), 501, 2, 100, 1), 15));
      assertThat(start.join(Duration.ofSeconds(40)))
          .isTrue();
      assertThat(thrown)
          .singleElement()
          .isInstanceOf(SandboxEstablishmentException.class);
    } finally {
      started.thenAccept(Process::destroyForcibly);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"error", "no-ack"})
  void closeReportsTheMonitorRefusalAndRequiresCleanupAcknowledgement(String mode) throws Exception {
    MacOsSessionProcess process = startFixture(mode);
    try {
      assertThatThrownBy(process::finish)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining(mode.equals("error") ? "fixture monitor refusal" : "without acknowledging");
    } finally {
      process.destroyForcibly();
      process.finish();
    }
  }

  @Test
  void invalidControlHandoverNeverExecutesThePayload() throws Exception {
    Path endpoint = temporary.resolve("invalid");
    Path marker = temporary.resolve("executed");
    var builder = TestProcesses.builder(List.of("/usr/bin/touch", marker.toString()))
        .redirectErrorStream(true)
        .redirectOutput(temporary.resolve("monitor.log")
        .toFile());
    builder.command(MacOsProcessGroup.wrap(builder.command(), builder.environment(), endpoint.toString()));
    Process monitor = TestProcesses.startBuilder(builder);
    Path commands = Path.of(endpoint + "-in");
    Path states = Path.of(endpoint + "-out");
    try {
      long deadline = System.nanoTime() + Duration.ofSeconds(3)
          .toNanos();
      while ((!Files.exists(commands) || !Files.exists(states)) && monitor.isAlive() && System.nanoTime() < deadline) {
        Thread.sleep(2);
      }
      try (var input = new RandomAccessFile(commands.toFile(), "rw"); var output = new RandomAccessFile(states.toFile(), "rw")) {
        input.writeBytes("WRONG\n");
        assertThat(monitor.waitFor(3, TimeUnit.SECONDS))
            .isTrue();
        assertThat(monitor.exitValue())
            .isNotZero();
        assertThat(marker)
            .doesNotExist();
        assertThat(Files.readString(temporary.resolve("monitor.log")))
            .contains("Invalid launcher control handover");
      }
    } finally {
      if (!monitor.waitFor(1, TimeUnit.SECONDS)) {
        monitor.destroyForcibly();
      }
      Files.deleteIfExists(commands);
      Files.deleteIfExists(states);
    }
  }

  @Test
  void theLauncherLostBeforeOpeningItsFifosCannotLeaveAnUnboundedMonitorOrExecuteThePayload() throws Exception {
    Path marker = temporary.resolve("never-executed");
    Path log = temporary.resolve("handover-timeout.log");
    var builder = TestProcesses.builder(List.of("/usr/bin/touch", marker.toString()))
        .redirectErrorStream(true)
        .redirectOutput(log.toFile());
    builder.command(MacOsProcessGroup.wrap(builder.command(), builder.environment(), temporary.resolve("unopened")
        .toString(),
        dev.marcinromanowski.warden.api.TerminalMode.NONE, Duration.ofMillis(200)));
    Process monitor = TestProcesses.startBuilder(builder);
    try {
      assertThat(monitor.waitFor(Duration.ofSeconds(3)))
          .isTrue();
      assertThat(monitor.exitValue())
          .isNotZero();
      assertThat(marker)
          .doesNotExist();
      assertThat(Files.readString(log))
          .contains("Launcher did not complete control handover before its deadline");
    } finally {
      if (monitor.isAlive()) {
        monitor.destroyForcibly();
        monitor.waitFor(Duration.ofSeconds(1));
      }
    }
  }

  private MacOsSessionProcess startFixture(String mode) throws Exception {
    return startFixture(mode, _ -> {});
  }

  private MacOsSessionProcess startFixture(String mode, java.util.function.LongConsumer enrollment) throws Exception {
    Path fixture = temporary.resolve("protocol-monitor.pl");
    try (var source = getClass()
        .getResourceAsStream("/unix-sockets/protocol-monitor.pl")) {
      Files.copy(source, fixture);
    }
    Process process = MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
        Files.createDirectories(temporary.resolve("ws-protocol")), Duration.ofSeconds(3), prepared -> {
          String endpoint = prepared.command()
              .get(3);
          prepared.command(List.of("/usr/bin/perl", fixture.toString(), endpoint, mode));
          return TestProcesses.startBuilder(prepared);
        }, TerminalMode.NONE, enrollment);
    return (MacOsSessionProcess) process;
  }
}
