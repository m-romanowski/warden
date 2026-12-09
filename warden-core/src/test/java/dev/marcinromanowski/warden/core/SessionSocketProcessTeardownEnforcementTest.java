package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@dev.marcinromanowski.warden.kernelguard.KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketProcessTeardownEnforcementTest {

  private final List<Long> started = new ArrayList<>();

  @TempDir
  Path temporary;

  @AfterEach
  void stopEverythingThisTestStarted() throws IOException {
    try (var pids = Files.list(temporary)) {
      for (Path file : pids.filter(path -> path.getFileName()
              .toString()
              .endsWith(".pid"))
          .toList()) {
        started.add(Long.parseLong(Files.readString(file)
            .strip()));
      }
    }
    for (long pid : started) {
      ProcessHandle.of(pid)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
  }

  private OsSandboxedProcess session(String script, Duration grace) throws IOException {
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    ProcessBuilder builder = TestProcesses.builder(
        List.of("/bin/bash", "-c", "cd '" + temporary + "' || exit 9\n" + script))
        .redirectErrorStream(true)
        .redirectOutput(temporary.resolve("payload-" + System.nanoTime() + ".log")
        .toFile());
    Process payload = MacOsSessionControl.start(builder, directory.path(), Duration.ofSeconds(5), TestProcesses::startBuilder);
    started.add(payload.pid());
    Path profile = Files.createFile(temporary.resolve("profile-" + payload.pid() + ".sb"));
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    return SessionSocketTestSupport.sandboxed(payload, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(grace));
  }

  private void await(Path signal) throws InterruptedException {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (!Files.exists(signal) && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
    assertThat(signal)
        .exists();
  }

  @Test
  void closeEndsTheDescendantThePayloadForksAfterSigterm() throws Exception {
    OsSandboxedProcess session = session(
        """
        trap 'echo trapped >> trap.log; /bin/sleep 60 & echo $! > late.pid.next; /bin/mv late.pid.next late.pid' TERM
        echo > ready
        while :; do /bin/sleep 0.05; done
        """, Duration.ofSeconds(1));
    await(temporary.resolve("ready"));

    long closeStart = System.nanoTime();
    session.close();
    System.out.println("FORK close-ms=" + (System.nanoTime() - closeStart) / 1_000_000);
    try (var listing = Files.list(temporary)) {
      System.out.println("FORK listing " + listing.map(path -> path.getFileName()
              .toString())
          .toList());
    }
    try (var logs = Files.list(temporary)) {
      for (Path log : logs.filter(path -> path.toString()
          .endsWith(".log"))
          .toList()) {
        System.out.println("FORK log " + log.getFileName() + ": " + Files.readString(log));
      }
    }
    await(temporary.resolve("late.pid"));
    long late = Long.parseLong(Files.readString(temporary.resolve("late.pid"))
        .strip());
    Thread.sleep(200);
    System.out.println("LATE pid=" + late + " alive=" + ProcessHandle.of(late)
        .map(ProcessHandle::isAlive)
        .orElse(false));
    assertThat(ProcessHandle.of(late)
        .map(ProcessHandle::isAlive))
        .isNotEqualTo(Optional.of(true));
  }

  @Test
  void theMeasuredShellSleepIsExcludedFromTheCloseOverhead() throws Exception {
    List<Long> millis = new ArrayList<>();
    List<Long> handlers = new ArrayList<>();
    List<Long> overheads = new ArrayList<>();
    for (int round = 0; round < 8; round++) {
      Path ready = temporary.resolve("ready-" + round);
      OsSandboxedProcess session = session(
          """
          /bin/sh -c 'echo $$ > child-%1$d.pid; trap "LC_ALL=C; TIMEFORMAT=%%R; { time /bin/sleep 0.03; } 2>sleep-%1$d; exit 0" TERM; echo > %2$s; while :; do /bin/sleep 0.01; done' &
          wait
          """.formatted(round, ready.getFileName()), Duration.ofSeconds(2));
      await(ready);
      long start = System.nanoTime();
      session.close();
      long elapsed = (System.nanoTime() - start) / 1_000_000;
      long handled = Math.round(Double.parseDouble(Files.readString(temporary.resolve("sleep-" + round))
          .strip()) * 1000);
      millis.add(elapsed);
      handlers.add(handled);
      overheads.add(elapsed - handled);
      assertThat(handled)
          .isGreaterThanOrEqualTo(30L);
    }
    System.out.println("SHELL-CLOSE-MS " + millis + " HANDLER-MS " + handlers + " OVERHEAD-MS " + overheads);
    assertThat(overheads.stream()
        .sorted()
        .toList()
        .get(millis.size() / 2))
        .isLessThan(100L);
  }

  @Test
  void closeOfTheSessionWhoseDescendantNeedsThirtyMillisecondsAfterSigtermStaysFast() throws Exception {
    List<Long> millis = new ArrayList<>();
    List<Long> handlers = new ArrayList<>();
    for (int round = 0; round < 8; round++) {
      Path ready = temporary.resolve("ready-" + round);
      OsSandboxedProcess session = session(
          """
          /opt/homebrew/bin/python3 -I -c '
          import os, pathlib, signal, sys, time
          def finish(signum, frame):
              before = time.monotonic_ns()
              while time.monotonic_ns()-before < 30_000_000:
                  pass
              completed.write_text(str(time.monotonic_ns()-before))
              os._exit(0)
          completed = pathlib.Path(sys.argv[3])
          signal.signal(signal.SIGTERM, finish)
          pid_file = pathlib.Path(sys.argv[1])
          pid_file.write_text(str(os.getpid()))
          ready_file = pathlib.Path(sys.argv[2])
          ready_file.touch()
          while True:
              time.sleep(.01)
          ' child-%1$d.pid %2$s completed-%1$d &
          wait
          """.formatted(round, ready.getFileName()), Duration.ofSeconds(2));
      await(ready);
      long start = System.nanoTime();
      session.close();
      millis.add((System.nanoTime() - start) / 1_000_000);
      long handled = Long.parseLong(Files.readString(temporary.resolve("completed-" + round))) / 1_000_000;
      handlers.add(handled);
      assertThat(handled)
          .isGreaterThanOrEqualTo(30L);
    }
    System.out.println("PYTHON-CLOSE-MS " + millis + " HANDLER-MS " + handlers);
    assertThat(millis.stream()
        .sorted()
        .toList()
        .get(millis.size() / 2))
        .isLessThan(150L);
  }

  @Test
  void theTotalCloseWaitStaysWithinTwoGracePeriodsWhenEverythingIgnoresSigterm() throws Exception {
    OsSandboxedProcess session = session(
        """
        trap '' TERM
        /bin/sh -c 'trap "" TERM; echo $$ > stubborn.pid; echo > ready; while :; do /bin/sleep 0.05; done' &
        while :; do /bin/sleep 0.05; done
        """, Duration.ofMillis(500));
    await(temporary.resolve("ready"));
    long stubborn = Long.parseLong(Files.readString(temporary.resolve("stubborn.pid"))
        .strip());

    long start = System.nanoTime();
    session.close();
    long elapsed = (System.nanoTime() - start) / 1_000_000;

    Thread.sleep(100);
    System.out.println("STUBBORN close-ms=" + elapsed + " alive=" + ProcessHandle.of(stubborn)
        .map(ProcessHandle::isAlive)
        .orElse(false));
    assertThat(elapsed)
        .isLessThan(900L);
    assertThat(ProcessHandle.of(stubborn)
        .map(ProcessHandle::isAlive))
        .isNotEqualTo(Optional.of(true));
  }

  @Test
  void anInterruptedCloseStillForcesTheStubbornDescendant() throws Exception {
    OsSandboxedProcess session = session(
        """
        trap '' TERM
        /bin/sh -c 'trap "" TERM; echo $$ > stubborn.pid; echo > ready; while :; do /bin/sleep 0.05; done' &
        while :; do /bin/sleep 0.05; done
        """, Duration.ofSeconds(1));
    await(temporary.resolve("ready"));
    long stubborn = Long.parseLong(Files.readString(temporary.resolve("stubborn.pid"))
        .strip());
    boolean flag;
    long elapsed;
    try {
      Thread.currentThread()
          .interrupt();
      long start = System.nanoTime();
      session.close();
      elapsed = (System.nanoTime() - start) / 1_000_000;
      flag = Thread.currentThread()
          .isInterrupted();
    } finally {
      Thread.interrupted();
    }
    Thread.sleep(100);
    System.out.println("INTERRUPTED close-ms=" + elapsed + " flag=" + flag + " stubbornAlive=" + ProcessHandle.of(
            stubborn)
        .map(ProcessHandle::isAlive)
        .orElse(false));
    assertThat(flag)
        .isTrue();
    assertThat(ProcessHandle.of(stubborn)
        .map(ProcessHandle::isAlive))
        .isNotEqualTo(Optional.of(true));
  }

  @Test
  void closeOfTheStubbornSessionCostsLessThanOneTenthOfOneCoreOnTheClosingThread() throws Exception {
    var threads = java.lang.management.ManagementFactory.getThreadMXBean();
    assertThat(threads.isCurrentThreadCpuTimeSupported())
        .isTrue();
    threads.setThreadCpuTimeEnabled(true);
    OsSandboxedProcess session = session(
        "trap '' TERM\necho > ready\nwhile :; do /bin/sleep 0.05; done\n", Duration.ofSeconds(1));
    await(temporary.resolve("ready"));
    long cpuStart = threads.getCurrentThreadCpuTime();
    long start = System.nanoTime();
    session.close();
    long wall = (System.nanoTime() - start) / 1_000_000;
    long cpu = (threads.getCurrentThreadCpuTime() - cpuStart) / 1_000_000;
    System.out.println("STUBBORN wall-ms=" + wall + " thread-cpu-ms=" + cpu);
    assertThat(cpu)
        .isPositive()
        .isLessThan(100L);
    assertThat(wall)
        .isBetween(900L, 1500L);
  }

  @Test
  void everyCapturedDescendantGetsTheGracePeriodToFinishItsSigtermHandler() throws Exception {
    OsSandboxedProcess session = session(
        """
        /bin/sleep 30 &
        echo $! > quick.pid
        /bin/sh -c 'echo $$ > slow.pid; trap "/bin/sleep 0.15; echo > handled; exit 0" TERM; echo > ready; while :; do /bin/sleep 0.01; done' &
        wait
        """, Duration.ofSeconds(2));
    await(temporary.resolve("ready"));

    session.close();

    System.out.println("GRACE handled=" + Files.exists(temporary.resolve("handled")));
    assertThat(temporary.resolve("handled"))
        .exists();
  }
}
