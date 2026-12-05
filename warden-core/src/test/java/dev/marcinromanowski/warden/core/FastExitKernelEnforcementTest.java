package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
@Tag("session-sweep")
class FastExitKernelEnforcementTest {

  private static final int RUNS = 100;
  private static final int HOGS = 8;
  private static final int NO_LABEL_RUNS = 20;
  private static final int HELD_RUNS = 5;
  private static final int HELD_ATTEMPTS = 300;
  private static final int KILLED_EXIT = 137;
  private static final int CONTROL_RUNS = 20;
  private static final Duration MARKER_LIMIT = Duration.ofSeconds(5);
  private static final Duration PROBE_LIMIT = Duration.ofSeconds(300);
  private static final Duration LEFT_LIMIT = Duration.ofSeconds(3);
  private static final Duration UNREADABLE_LIMIT = Duration.ofSeconds(2);
  private static final String MARKER = "ran";

  private final String token = SandboxedPayloadRows.token();
  private final String hogMarker = "hog-" + SandboxedPayloadRows.token();
  private int launches;

  @TempDir
  private Path scratch;

  @Test
  void sandboxThatEndsFastIsAcceptedWithItsExitCodeAndLeavesNothing() throws Exception {
    List<String> wrong = new ArrayList<>();
    for (boolean loaded : new boolean[] {false, true}) {
      List<Process> hogs = loaded ? hogs() : List.of();
      try {
        for (Map.Entry<String, Integer> payload : Map.of("exit 3", 3, "/bin/sleep " + token + " & exit 3", 3, "/bin/sleep " + token
            + " & /bin/sleep " + token + " & exit 1", 1)
            .entrySet()) {
          String label = (loaded ? "loaded " : "idle ") + payload.getKey();
          for (int run = 0; run < RUNS; run++) {
            launchAndEnd(SeamedCaptureLaunchHost.started(_ -> {}), payload.getKey(), payload.getValue(), label, wrong);
          }
        }
      } finally {
        stop(hogs);
      }
    }
    System.out.println("OBSERVED " + 6 * RUNS + " fast launches, wrong " + wrong.size());

    assertThat(wrong)
        .isEmpty();
  }

  @Test
  void outerKilledBeforeTheCaptureIsRefusedRunsNoPayloadAndLeavesNothing() throws Exception {
    List<String> wrong = new ArrayList<>();
    Map<String, Integer> outcomes = new TreeMap<>();
    List<Process> hogs = hogs();
    try {
      for (int run = 0; run < RUNS; run++) {
        SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.before(outer -> {
          outer.destroyForcibly();
          awaitEnd(outer);
        });
        outcomes.merge(killedOutcome(host, run, wrong), 1, Integer::sum);
      }
    } finally {
      stop(hogs);
    }
    Map<String, Integer> control = new TreeMap<>();
    for (int run = 0; run < CONTROL_RUNS; run++) {
      control.merge(killedOutcome(SeamedCaptureLaunchHost.before(_ -> {}), run, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED outer killed before the capture " + outcomes + ", not killed " + control);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused naming exit 137, no marker");
    assertThat(control)
        .containsOnlyKeys("accepted alive, ended by close, marker");
  }

  @Test
  void outerKilledWithinThreeMillisecondsOfItsStartRunsNoPayloadUnlessItsLaunchLetItGoAndLeavesNothing() throws Exception {
    List<String> wrong = new ArrayList<>();
    Map<String, Integer> outcomes = new TreeMap<>();
    List<Process> hogs = hogs();
    try {
      for (int run = 0; run < RUNS; run++) {
        long delay = TimeUnit.MICROSECONDS.toNanos(ThreadLocalRandom.current()
            .nextLong(0, 3000));
        SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(outer -> {
          long until = System.nanoTime() + delay;
          while (System.nanoTime() - until < 0) {
            Thread.onSpinWait();
          }
          outer.destroyForcibly();
        });
        outcomes.merge(killedOutcome(host, run, wrong), 1, Integer::sum);
      }
    } finally {
      stop(hogs);
    }
    Map<String, Integer> afterThePayloadRan = new TreeMap<>();
    for (int run = 0; run < CONTROL_RUNS; run++) {
      afterThePayloadRan.merge(killedOutcome(SeamedCaptureLaunchHost.started(_ -> {}), run, wrong, true), 1, Integer::sum);
    }
    System.out.println("OBSERVED outer killed within 3 ms of its start " + outcomes + ", killed once its payload ran "
        + afterThePayloadRan);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes.keySet())
        .isSubsetOf("refused naming exit 137, no marker", "refused at the byte, no marker", "ended, marker", "ended, no marker",
            "accepted alive, ended by close, marker", "accepted alive, ended by close, no marker");
    assertThat(afterThePayloadRan)
        .containsOnlyKeys("ended, marker");
  }

  @Test
  void initHeldPastItsKilledOuterWithoutTheParentDeathSignalIsEndedThroughItsPidfdWhenTheReleaseScanCannotRead() throws Exception {
    List<String> wrong = new ArrayList<>();
    Map<String, Integer> voided = new TreeMap<>();
    int held = 0;
    int attempts = 0;
    while (held < HELD_RUNS && attempts < HELD_ATTEMPTS) {
      attempts++;
      long delay = TimeUnit.MICROSECONDS.toNanos(ThreadLocalRandom.current()
          .nextLong(0, 3000));
      AtomicBoolean unreadable = new AtomicBoolean();
      AtomicInteger refusedScans = new AtomicInteger();
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.startedScanning(_ -> {}, real -> sessionId -> {
        if (!unreadable.get()) {
          return real.scan(sessionId);
        }
        refusedScans.incrementAndGet();
        return SandboxEndScanOutcome.unreadable("the seam refused the release scan");
      })
          .startingThrough(FastExitKernelEnforcementTest::withoutTheParentDeathSignal);
      SandboxedProcess process;
      try {
        process = launcher(host, _ -> {})
            .launch(markedRequest("/bin/sleep " + token + " & /bin/sleep " + token));
      } catch (SandboxEstablishmentException refused) {
        voided.merge("refused", 1, Integer::sum);
        continue;
      }
      long until = System.nanoTime() + delay;
      while (System.nanoTime() - until < 0) {
        Thread.onSpinWait();
      }
      host.outer()
          .destroyForcibly();
      host.outer()
          .waitFor();
      long init = host.initPid();
      OptionalLong started = init < 0 ? OptionalLong.empty() : DescriptorExhaustionProbe.heldPastItsOuter(init, voided);
      if (started.isEmpty()) {
        if (init < 0) {
          voided.merge("notCaptured", 1, Integer::sum);
        }
        Throwable closed = catchThrowable(process::close);
        if (closed != null) {
          wrong.add("attempt " + attempts + " voided, and its close did not confirm the end: " + closed);
        }
        continue;
      }
      held++;
      unreadable.set(true);
      Throwable closed = catchThrowable(process::close);
      boolean stillRuns = BwrapSessionReleaseEnforcementTest.stillRuns(init, started.getAsLong());
      SandboxEndScanKind left = SessionEndLimitProbe.carriers(host.sessionId());
      Optional<String> kept = reclaim(host.sessionId());
      if (closed != null || stillRuns || left != SandboxEndScanKind.EMPTY || refusedScans.get() == 0 || kept.isPresent()) {
        wrong.add("attempt " + attempts + " close=" + closed + " initStillRuns=" + stillRuns + " carriers=" + left + " refusedScans="
            + refusedScans.get() + " keptAtTheReclaim=" + kept);
      }
    }
    System.out.println("OBSERVED held " + held + " of " + HELD_RUNS + " in " + attempts + " launches, voided " + voided);

    assertThat(wrong)
        .isEmpty();
    assertThat(held)
        .isEqualTo(HELD_RUNS);
    assertThat(SandboxedPayloadRows.carryingAfter(token, LEFT_LIMIT))
        .isEmpty();
  }

  @Test
  void launchWithNoReadableLabelIsRefusedWithoutWaitingForOneAndLeavesNothing() throws Exception {
    List<String> wrong = new ArrayList<>();
    long longest = 0;
    for (int run = 0; run < NO_LABEL_RUNS; run++) {
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.withoutLabels();
      long began = System.nanoTime();
      try {
        SandboxedProcess process = launcher(host, _ -> {})
            .launch(markedRequest("exit 0"));
        process.close();
        wrong.add("run " + run + " was not refused");
      } catch (SandboxEstablishmentException refused) {
        longest = Math.max(longest, System.nanoTime() - began);
        if (SessionEndLimitProbe.carriers(host.sessionId()) != SandboxEndScanKind.EMPTY) {
          wrong.add("run " + run + " left a carrier after: " + refused.getMessage());
        }
      }
    }
    System.out.println("OBSERVED longest refusal with no readable label " + Duration.ofNanos(longest)
        .toMillis() + " ms");

    assertThat(Duration.ofNanos(longest))
        .isLessThan(UNREADABLE_LIMIT);
    assertThat(wrong)
        .isEmpty();
    assertThat(SandboxedPayloadRows.carryingAfter(token, LEFT_LIMIT))
        .isEmpty();
  }

  @Test
  void freshJvmLaunchesThreeHundredInstantExitsUnderLoadWithNoRefusal() throws Exception {
    List<Process> hogs = hogs();
    String result;
    try {
      List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
          .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), SessionEndLimitProbe.class
          .getName(), "instantExits", scratch.toString(), "fresh", "300");
      SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command), PROBE_LIMIT, command);
      System.out.println(child.output());
      result = child.output()
          .lines()
          .filter(line -> line.startsWith("run "))
          .findFirst()
          .orElse("no result, exit " + child.exitCode() + ": " + child.output());
    } finally {
      stop(hogs);
    }

    assertThat(result)
        .startsWith("run launches=300 refused=0 ")
        .endsWith(" codes=[0]");
  }

  private void launchAndEnd(SeamedCaptureLaunchHost host, String script, int code, String label, List<String> wrong)
      throws IOException, InterruptedException {
    List<String> lines = new CopyOnWriteArrayList<>();
    SandboxedProcess process;
    try {
      process = launcher(host, lines::add)
          .launch(markedRequest(script));
    } catch (SandboxEstablishmentException refused) {
      wrong.add(label + " refused: " + refused.getMessage());
      return;
    }
    boolean ended = process.waitFor(Duration.ofSeconds(5));
    Optional<Integer> exit = process.exitCode();
    process.close();
    if (!ended || !exit.equals(Optional.of(code))) {
      wrong.add(label + " ended=" + ended + " exit=" + exit + " expected " + code);
    }
    if (SessionEndLimitProbe.carriers(host.sessionId()) != SandboxEndScanKind.EMPTY) {
      wrong.add(label + " left a carrier after close");
    }
  }

  private String killedOutcome(SeamedCaptureLaunchHost seamed, int run, List<String> wrong) throws IOException {
    return killedOutcome(seamed, run, wrong, false);
  }

  private String killedOutcome(SeamedCaptureLaunchHost seamed, int run, List<String> wrong, boolean killedOnceItRan)
      throws IOException {
    WrittenInputProcess[] recorded = new WrittenInputProcess[1];
    SeamedCaptureLaunchHost host = seamed.startedAs(real -> {
      recorded[0] = new WrittenInputProcess(real);
      return recorded[0];
    });
    String outcome;
    SandboxLaunchRequest request = markedRequest("echo ran > " + MARKER + "; /bin/sleep " + token + " & /bin/sleep " + token);
    Path marker = request.sandboxRoot()
        .resolve(MARKER);
    try {
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(request);
      if (recorded[0] == null || recorded[0].written() != 1) {
        wrong.add("run " + run + " was accepted with no byte written to its sandbox");
      }
      if (killedOnceItRan) {
        awaitMarker(marker);
        host.outer()
            .destroyForcibly();
      }
      boolean ended = process.waitFor(Duration.ofSeconds(5));
      Optional<Integer> exit = process.exitCode();
      outcome = ended ? "ended" : "accepted alive, ended by close";
      if (ended && !exit.equals(Optional.of(KILLED_EXIT)) || !ended && (exit.isPresent() || !process.isAlive())) {
        wrong.add("run " + run + " " + outcome + " exit=" + exit + " isAlive=" + process.isAlive());
      }
      Throwable closed = catchThrowable(process::close);
      if (closed != null) {
        wrong.add("run " + run + " " + outcome + " but close() did not confirm the end: " + closed);
      }
      outcome += Files.exists(marker) ? ", marker" : ", no marker";
    } catch (SandboxEstablishmentException refused) {
      String named = ", and bwrap pid " + host.outer()
          .pid() + " ended with exit " + KILLED_EXIT + ", so warden let no payload go";
      String message = refused.getMessage();
      boolean atTheByte = message.startsWith("writing the byte that lets the payload go") && message.endsWith(
          ", so warden let no payload go");
      outcome = message.endsWith(named) ? "refused naming exit 137" : atTheByte ? "refused at the byte" : "refused: " + message;
      outcome += Files.exists(marker) ? ", marker" : ", no marker";
    }
    List<String> left = SandboxedPayloadRows.carryingAfter(token, LEFT_LIMIT);
    if (!left.isEmpty()) {
      wrong.add("run " + run + " " + outcome + " left " + left);
    }
    return outcome;
  }

  private static void awaitMarker(Path marker) {
    long deadline = System.nanoTime() + MARKER_LIMIT.toNanos();
    while (!Files.exists(marker) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(1));
    }
  }

  private static Optional<String> reclaim(String sessionId) throws IOException {
    Path root = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(sessionId);
    if (!Files.isDirectory(root)) {
      return Optional.empty();
    }
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    return new BwrapSession(root, lock, SandboxTimeouts.defaults(), _ -> {}, TestHostTools.SUDO)
        .release();
  }

  private BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host, Consumer<String> diagnostics) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), diagnostics, host);
  }

  private SandboxLaunchRequest markedRequest(String script) throws IOException {
    String name = "fast-" + launches++;
    Path root = Files.createDirectories(scratch.resolve(name));
    return SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", script), 0,
        List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE)));
  }

  private List<Process> hogs() throws IOException {
    int cpus = Runtime.getRuntime()
        .availableProcessors();
    List<Process> hogs = new ArrayList<>();
    for (int hog = 0; hog < HOGS; hog++) {
      hogs.add(TestProcesses.start(List.of("/usr/bin/taskset", "-c", String.valueOf(hog % cpus), "/bin/sh", "-c", "while :; do :;"
          + " done # " + hogMarker)));
    }
    return hogs;
  }

  private static void stop(List<Process> processes) {
    processes.forEach(Process::destroyForcibly);
    processes.forEach(FastExitKernelEnforcementTest::awaitEnd);
  }

  static List<String> withoutTheParentDeathSignal(List<String> argv) {
    List<String> without = new ArrayList<>(argv);
    without.remove("--die-with-parent");
    return without;
  }

  private static void awaitEnd(Process process) {
    try {
      process.waitFor(PROBE_LIMIT.toSeconds(), TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
