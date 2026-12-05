package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

final class DescriptorExhaustionProbe {

  private static final int ATTEMPTS = 60;
  private static final long EARLIEST_KILL_MICROS = 3000;
  private static final Duration SETTLE = Duration.ofMillis(100);
  private static final long SIGKILL_BIT = 1L << 8;

  private DescriptorExhaustionProbe() {
  }

  static void main(String[] arguments) throws Exception {
    Path scratch = Path.of(arguments[0]);
    String name = arguments[1];
    long self = ProcessHandle.current()
        .pid();
    String[] limits = openFilesLimits(self);
    String token = SandboxedPayloadRows.token();
    List<String> reported = new CopyOnWriteArrayList<>();
    int refused = 0;
    Map<String, Integer> voided = new TreeMap<>();
    for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
      Path root = Files.createDirectories(scratch.resolve(name + "-" + attempt));
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, name + "-" + attempt, SandboxedPayloadRows.forkingSleepers(
          token), 0, List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE)));
      long killAfter = TimeUnit.MICROSECONDS.toNanos(ThreadLocalRandom.current()
          .nextLong(0, EARLIEST_KILL_MICROS));
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
          .startingThrough(FastExitKernelEnforcementTest::withoutTheParentDeathSignal);
      SandboxedProcess process;
      try {
        process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), reported::add, host)
            .launch(request);
      } catch (SandboxEstablishmentException refusal) {
        refused++;
        continue;
      }
      try {
        long until = System.nanoTime() + killAfter;
        while (System.nanoTime() - until < 0) {
          Thread.onSpinWait();
        }
        host.outer()
            .destroyForcibly();
        host.outer()
            .waitFor();
        long init = host.initPid();
        OptionalLong started = init < 0 ? voided(voided, "notCaptured") : heldPastItsOuter(init, voided);
        if (started.isEmpty()) {
          continue;
        }
        requireZero(setOpenFilesLimit(self, (openDescriptors(self) + 48) + ":" + limits[1]));
        List<FileInputStream> descriptors = new ArrayList<>();
        boolean exhausted;
        boolean alive;
        boolean waited;
        Optional<Integer> exit;
        try {
          exhausted = exhaust(descriptors);
          alive = process.isAlive();
          waited = process.waitFor(Duration.ofMillis(5));
          exit = process.exitCode();
        } finally {
          for (FileInputStream descriptor : descriptors) {
            descriptor.close();
          }
          requireZero(setOpenFilesLimit(self, limits[0] + ":" + limits[1]));
        }
        boolean stillHeld = BwrapSessionReleaseEnforcementTest.stillRuns(init, started.getAsLong());
        System.out.println("run exhausted=" + exhausted + " held=" + stillHeld + " isAlive=" + alive + " waitFor=" + waited + " exitCode="
            + exit + " attempts=" + attempt + " refused=" + refused + " voided=" + voided + " reported=" + reported.stream()
            .anyMatch(line -> line.contains("counts as running")));
        return;
      } finally {
        process.close();
      }
    }
    System.out.println("run exhausted=false held=false no init outlived its outer in " + ATTEMPTS + " launches refused=" + refused
        + " voided=" + voided + " reported=false");
  }

  static OptionalLong heldPastItsOuter(long init, Map<String, Integer> voided) throws InterruptedException {
    Optional<ProcStat> first = ProcStat.read(Path.of("/proc"), init)
        .filter(stat -> !stat.ended());
    if (first.isEmpty()) {
      return voided(voided, "endedByTheReap");
    }
    long started = first.get()
        .startTicks();
    if (killPending(init)) {
      return voided(voided, "killPendingAtTheReap");
    }
    Thread.sleep(SETTLE);
    if (!BwrapSessionReleaseEnforcementTest.stillRuns(init, started)) {
      return voided(voided, "endedInTheSettle");
    }
    if (killPending(init)) {
      return voided(voided, "killPendingAfterTheSettle");
    }
    return OptionalLong.of(started);
  }

  private static OptionalLong voided(Map<String, Integer> voided, String reason) {
    voided.merge(reason, 1, Integer::sum);
    return OptionalLong.empty();
  }

  private static boolean killPending(long pid) {
    try {
      List<String> status = Files.readAllLines(Path.of("/proc", String.valueOf(pid), "status"));
      return ((mask(status, "SigPnd:") | mask(status, "ShdPnd:")) & SIGKILL_BIT) != 0;
    } catch (IOException gone) {
      return true;
    }
  }

  private static long mask(List<String> status, String field) {
    return status.stream()
        .filter(line -> line.startsWith(field))
        .map(line -> Long.parseUnsignedLong(line.substring(field.length())
            .strip(), 16))
        .findFirst()
        .orElse(-1L);
  }

  static void requireZero(SandboxExecResult result) {
    if (result.exitCode() != 0) {
      throw new IllegalStateException("exit " + result.exitCode() + ": " + result.output());
    }
  }

  static String[] openFilesLimits(long pid) throws IOException {
    return Files.readAllLines(Path.of("/proc", String.valueOf(pid), "limits"))
        .stream()
        .filter(line -> line.startsWith("Max open files"))
        .map(line -> line.replaceAll("Max open files\\s+", "")
            .strip()
            .split("\\s+"))
        .findFirst()
        .orElseThrow();
  }

  private static SandboxExecResult setOpenFilesLimit(long pid, String softAndHard) throws IOException {
    return TestProcesses.run(List.of("/usr/bin/prlimit", "--pid", String.valueOf(pid), "--nofile=" + softAndHard));
  }

  static long openDescriptors(long pid) throws IOException {
    try (Stream<Path> descriptors = Files.list(Path.of("/proc", String.valueOf(pid), "fd"))) {
      return descriptors.count();
    }
  }

  static boolean exhaust(List<FileInputStream> descriptors) {
    try {
      while (descriptors.size() < 100_000) {
        descriptors.add(new FileInputStream("/dev/null"));
      }
      return false;
    } catch (IOException exhausted) {
      return true;
    }
  }
}
