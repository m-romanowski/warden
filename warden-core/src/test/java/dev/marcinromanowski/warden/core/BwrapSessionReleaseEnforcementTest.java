package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.lang.reflect.Method;
import java.net.StandardProtocolFamily;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
@Tag("session-sweep")
class BwrapSessionReleaseEnforcementTest {

  private static final Pattern SESSION_ID = Pattern.compile("[0-9a-f]{32}");
  private static final int LOOPS = 30;
  private static final long RELISTING_CPU_PER_LISTING_LIMIT_MS = 55;
  private static final List<Long> LAUNCH_FAILURE_PAUSES_MICROS = List.of(0L, 100L, 300L, 1000L, 3000L, 10000L, 30000L);
  private static final int FAILED_LAUNCHES = 42;
  private static final Duration LEFT_LIMIT = Duration.ofSeconds(3);
  private static final int STOP_RACES = 40;
  private static final int END_RUNS = 10;
  private static final Duration TICK_WINDOW = Duration.ofMillis(5);
  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final String TICKING_MEMBER = "/bin/sh -c 'echo ready; while :; do echo x >> ticks; done'";
  private static final String LOGGING_TERM_CHILD = "/bin/sh -c 'trap \"if [ -e end-reported ]; then echo term late; elif [ -e"
      + " forced-entered ]; then echo term during; else echo term before; fi; exit\" TERM; echo trap-ready; while :; do /bin/sleep 1 & wait"
      + " $!; done'";
  private static final String SEES_MARKERS = "[ -e marker-visible ] && echo sees-markers";
  private static final String OUTLIVED_TOP = "/bin/sh -c \"$0\" & while [ ! -e go ]; do /bin/sleep 0.01; done; exit 7";
  private static final String LIVING_CHILD = "echo ready; while [ ! -e stop ]; do /bin/sleep 0.002; done";
  private static final int SAMPLED_RUNS = 50;
  private static final int SAMPLES_AFTER_THE_END = 20;
  private static final int LISTED_LAUNCHES = 60;
  private static final Duration PROBE_LIMIT = Duration.ofSeconds(120);
  private static final Duration ZOMBIE_LEADER_LIMIT = Duration.ofSeconds(10);
  private static final String WORKER_OUTLIVES_ITS_LEADER =
      """
      #include <pthread.h>
      #include <unistd.h>

      static void *worker(void *ignored) {
        for (;;) {
          pause();
        }
        return ignored;
      }

      int main(void) {
        pthread_t thread;
        pthread_create(&thread, 0, worker, 0);
        pthread_exit(0);
      }
      """;

  private final String token = SandboxedPayloadRows.token();

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(true);
  }

  @Test
  void failedLaunchLeavesNoLiveTaskCarryingTheSession() throws IOException {
    for (int loop = 0; loop < LOOPS; loop++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      BwrapSandboxedProcessLauncher launcher = launcher(host, message -> {
        if (message.startsWith("sandboxed process started")) {
          throw new IllegalStateException("stop after the start");
        }
      });
      SandboxLaunchRequest request = request("failed-" + loop);

      Throwable thrown = catchThrowable(() -> launcher.launch(request));

      assertThat(thrown)
          .isInstanceOf(IllegalStateException.class);
      assertThat(liveTasksOf(host.sessionId()))
          .isEmpty();
      assertThat(LinuxSessionState.wardenProfiles())
          .noneMatch(profile -> profile.contains(host.sessionId()));
    }
  }

  @ParameterizedTest(name = "payload let go before the report {0}")
  @ValueSource(booleans = {true, false})
  void launchFailingOnItsStartedReportAtAnyMomentOfTheSetupLeavesNoProcessOfTheSession(boolean opened) throws IOException {
    List<String> left = new ArrayList<>();
    for (int loop = 0; loop < FAILED_LAUNCHES; loop++) {
      boolean atTheFork = loop % 2 == 0;
      long pauseMicros = atTheFork ? ThreadLocalRandom.current()
          .nextLong(0, 2000) : LAUNCH_FAILURE_PAUSES_MICROS.get(loop / 2 % LAUNCH_FAILURE_PAUSES_MICROS.size());
      CapturingLaunchHost host = new CapturingLaunchHost();
      BwrapSandboxedProcessLauncher launcher = launcher(host, message -> {
        if (message.startsWith("sandboxed process started")) {
          if (opened) {
            PayloadGate.open(host.session());
          }
          if (atTheFork) {
            awaitTheFirstChild(Long.parseLong(message.substring(message.indexOf("pid=") + "pid=".length())
                .strip()));
            long until = System.nanoTime() + pauseMicros * 1000;
            while (System.nanoTime() - until < 0) {
              Thread.onSpinWait();
            }
          } else {
            SandboxedPayloadRows.pause(Duration.ofNanos(pauseMicros * 1000));
          }
          throw new IllegalStateException("stop after the start");
        }
      });
      SandboxLaunchRequest request = request("failed-at-" + opened + "-" + loop);

      catchThrowable(() -> launcher.launch(request));

      List<String> live = liveTasksAfter(host.sessionId(), LEFT_LIMIT);
      if (!live.isEmpty()) {
        left.add((atTheFork ? "after the fork " : "") + pauseMicros + " us " + live);
        live.forEach(line -> ProcessHandle.of(Long.parseLong(line.strip()
                .split("\\s+")[1]))
            .ifPresent(ProcessHandle::destroyForcibly));
      }
    }

    assertThat(left)
        .isEmpty();
  }

  private static void awaitTheFirstChild(long pid) {
    Path children = Path.of("/proc", String.valueOf(pid), "task", String.valueOf(pid), "children");
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    try {
      while (Files.readString(children)
          .isBlank() && System.nanoTime() - deadline < 0) {
        Thread.onSpinWait();
      }
    } catch (IOException gone) {
      return;
    }
  }

  @Test
  void termRacingForcedDestroyIsHandledByNoPayloadProcessOnceWaitForReportedTheEndAfterTheForcedCall() throws Exception {
    List<String> late = new ArrayList<>();
    List<String> sentAfterTheMark = new ArrayList<>();
    int termsSent = 0;
    int during = 0;
    int handledTerms = 0;
    int sawMarkers = 0;
    int ended = 0;
    for (int race = 0; race < STOP_RACES; race++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      Path root = Files.createDirectories(scratch.resolve("race-" + race));
      Files.createFile(root.resolve("marker-visible"));
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "race-" + race, List.of("/bin/sh", "-c",
          SEES_MARKERS + "; " + LOGGING_TERM_CHILD + " & " + LOGGING_TERM_CHILD + " & /bin/sleep " + token + " & wait"), 0,
          List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ)));
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(request);
      awaitLines(request.logFile()
          .toPath(), "trap-ready", 2, LEFT_LIMIT);
      final Thread closing = Thread.ofPlatform()
          .start(() -> catchThrowable(process::close));
      SandboxedPayloadRows.pause(Duration.ofNanos(ThreadLocalRandom.current()
          .nextLong(0, 20_000_000)));
      Files.createFile(root.resolve("forced-entered"));
      catchThrowable(process::destroyForcibly);
      ended += process.waitFor(LEFT_LIMIT) ? 1 : 0;
      Files.createFile(root.resolve("end-reported"));
      closing.join(Duration.ofSeconds(10));
      process.close();
      long shut = host.gatesShutAt()
          .getFirst();
      List<Long> sent = host.termsSentAt();
      long after = sent.stream()
          .filter(sentAt -> sentAt - shut > 0)
          .count();
      if (after > 0) {
        sentAfterTheMark.add("race " + race + " sent " + after + " TERMs after the forced call shut the gate");
      }
      termsSent += sent.size();
      List<String> lines = Files.readAllLines(request.logFile()
          .toPath());
      sawMarkers += lines.contains("sees-markers") ? 1 : 0;
      for (String line : lines) {
        handledTerms += line.startsWith("term ") ? 1 : 0;
        during += line.equals("term during") ? 1 : 0;
        if (line.equals("term late")) {
          late.add("race " + race + " handled a TERM once waitFor() had reported the end after the forced call");
        }
      }
      assertThat(liveTasksAfter(host.sessionId(), LEFT_LIMIT))
          .isEmpty();
    }
    System.out.println("OBSERVED terms sent " + termsSent + ", handled " + handledTerms + ", during the forced call " + during);

    assertThat(sawMarkers)
        .isEqualTo(STOP_RACES);
    assertThat(ended)
        .isEqualTo(STOP_RACES);
    assertThat(handledTerms)
        .isPositive();
    assertThat(termsSent)
        .isPositive();
    assertThat(sentAfterTheMark)
        .isEmpty();
    assertThat(late)
        .isEmpty();
  }

  @Test
  void waitForAfterTheForcedCallReportsTheEndOnlyOnceTheStarvedInitHasEnded() throws Exception {
    int cpu = Runtime.getRuntime()
        .availableProcessors() - 1;
    List<String> grew = new ArrayList<>();
    int ended = 0;
    for (int run = 0; run < END_RUNS; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      Path root = Files.createDirectories(scratch.resolve("held-" + run));
      SandboxLaunchRequest request = tickingPayload("held-" + run, root);
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(request);
      awaitLine(request.logFile()
          .toPath(), "ready");
      long init = initOf(process.pid());
      assertThat(TestProcesses.run(List.of("/usr/bin/taskset", "-p", Long.toHexString(1L << cpu), String.valueOf(init)))
          .exitCode())
          .isZero();
      assertThat(TestProcesses.run(List.of("/usr/bin/chrt", "-i", "-p", "0", String.valueOf(init)))
          .exitCode())
          .isZero();
      Process hog = TestProcesses.start(List.of("/usr/bin/taskset", "-c", String.valueOf(cpu), "/bin/sh", "-c",
          "while :; do :; done # " + token));
      try {
        Files.createFile(root.resolve("go"));
        awaitOuterEnd(process.pid());
        catchThrowable(process::destroyForcibly);
        boolean reported = process.waitFor(LEFT_LIMIT);
        ended += reported ? 1 : 0;
        long ticksAtTheEnd = Files.size(root.resolve("ticks"));
        SandboxedPayloadRows.pause(TICK_WINDOW);
        long ticksAfter = Files.size(root.resolve("ticks"));
        if (ticksAfter > ticksAtTheEnd) {
          grew.add("run " + run + " ticks grew from " + ticksAtTheEnd + " to " + ticksAfter + " after waitFor() reported " + reported);
        }
      } finally {
        hog.destroyForcibly();
        hog.waitFor();
        process.close();
      }
    }

    assertThat(ended)
        .isEqualTo(END_RUNS);
    assertThat(grew)
        .isEmpty();
  }

  @Test
  void waitForAfterTheNaturalExitReportsTheEndOnlyOnceNoPayloadProcessRuns() throws Exception {
    List<String> grew = new ArrayList<>();
    List<Optional<Integer>> exits = new ArrayList<>();
    for (int run = 0; run < END_RUNS; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      Path root = Files.createDirectories(scratch.resolve("natural-" + run));
      SandboxLaunchRequest request = tickingPayload("natural-" + run, root);
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(request);
      try {
        awaitLine(request.logFile()
            .toPath(), "ready");
        Files.createFile(root.resolve("go"));
        boolean reported = process.waitFor(LEFT_LIMIT);
        long ticksAtTheEnd = Files.size(root.resolve("ticks"));
        SandboxedPayloadRows.pause(TICK_WINDOW);
        long ticksAfter = Files.size(root.resolve("ticks"));
        exits.add(process.exitCode());
        if (!reported || ticksAfter > ticksAtTheEnd) {
          grew.add("run " + run + " reported " + reported + ", ticks " + ticksAtTheEnd + " then " + ticksAfter);
        }
      } finally {
        process.close();
      }
    }

    assertThat(grew)
        .isEmpty();
    assertThat(exits)
        .containsOnly(Optional.of(0));
  }

  @Test
  void everyReadAfterTheNaturalExitAgreesWithTheInitInProc() throws Exception {
    List<String> contradictions = new ArrayList<>();
    int samples = 0;
    for (int run = 0; run < SAMPLED_RUNS; run++) {
      Path root = Files.createDirectories(scratch.resolve("sampled-" + run));
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "sampled-" + run, List.of("/bin/sh", "-c", OUTLIVED_TOP,
          LIVING_CHILD), 0, List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE)));
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(request);
      try {
        awaitLine(request.logFile()
            .toPath(), "ready");
        final long init = initOf(process.pid());
        final long started = startOf(init);
        Files.createFile(root.resolve("go"));
        awaitOuterEnd(process.pid());
        awaitExited(host.outer());
        long deadline = System.nanoTime() + LEFT_LIMIT.toNanos();
        int afterTheEnd = 0;
        while (afterTheEnd < SAMPLES_AFTER_THE_END && System.nanoTime() - deadline < 0) {
          boolean before = stillRuns(init, started);
          boolean apiAlive = process.isAlive();
          Optional<Integer> exit = process.exitCode();
          boolean waited = process.waitFor(Duration.ZERO);
          boolean after = stillRuns(init, started);
          samples++;
          if (after && (!apiAlive || exit.isPresent() || waited) || !before && (apiAlive || !exit.equals(Optional.of(7)) || !waited)) {
            contradictions.add("run " + run + " init in /proc before " + before + " after " + after + " while isAlive " + apiAlive
                + " exitCode " + exit + " waitFor(0) " + waited);
          }
          afterTheEnd += before || after ? 0 : 1;
        }
        if (afterTheEnd < SAMPLES_AFTER_THE_END) {
          contradictions.add("run " + run + " init still in /proc " + LEFT_LIMIT + " after the outer ended");
        }
      } finally {
        process.close();
      }
    }
    System.out.println("OBSERVED samples " + samples);

    assertThat(contradictions)
        .isEmpty();
  }

  @Test
  void initHeldPastTheOutersEndIsSeenRunningThroughItsPidfdWhileTheJvmHasNoDescriptorLeft() throws Exception {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), DescriptorExhaustionProbe.class
        .getName(), scratch.toString());
    List<String> wrong = new ArrayList<>();
    int held = 0;
    int exhausted = 0;
    boolean reported = false;
    List<String> attempts = new ArrayList<>();
    for (int run = 0; run < END_RUNS; run++) {
      List<String> launch = new ArrayList<>(command);
      launch.add("exhausted-" + run);
      SandboxExecResult child = TestProcesses.completed(TestProcesses.start(launch), PROBE_LIMIT, launch);
      Optional<String> line = child.output()
          .lines()
          .filter(each -> each.startsWith("run "))
          .findFirst();
      if (child.exitCode() != 0 || line.isEmpty()) {
        wrong.add("run " + run + " exit " + child.exitCode() + ": " + child.output());
        continue;
      }
      String result = line.get();
      exhausted += result.contains(" exhausted=true ") ? 1 : 0;
      attempts.add(result.replaceAll(".* attempts=(\\d+) refused=(\\d+) voided=(\\{[^}]*}) .*", "$1 refused $2 voided $3"));
      if (result.contains(" held=true ")) {
        held++;
        reported |= result.endsWith(" reported=true");
        if (!result.contains(" isAlive=true waitFor=false exitCode=Optional.empty ")) {
          wrong.add("run " + run + " init ran on both sides while " + result);
        }
      }
    }
    System.out.println("OBSERVED held " + held + " exhausted " + exhausted + " of " + END_RUNS + ", launches per held init " + attempts);

    assertThat(wrong)
        .isEmpty();
    assertThat(exhausted)
        .isEqualTo(END_RUNS);
    assertThat(held)
        .isEqualTo(END_RUNS);
    assertThat(reported)
        .isFalse();
  }

  @Test
  void profilesListedWhileSessionsAreReleasedNeverFailTheListing() throws Exception {
    AtomicBoolean launching = new AtomicBoolean(true);
    List<String> failures = new CopyOnWriteArrayList<>();
    AtomicLong listings = new AtomicLong();
    Thread lister = Thread.ofPlatform()
        .start(() -> {
          while (launching.get()) {
            try {
              LinuxSessionState.wardenProfiles();
              listings.incrementAndGet();
            } catch (IOException | RuntimeException failure) {
              failures.add(failure.toString());
            }
          }
        });
    try {
      for (int run = 0; run < LISTED_LAUNCHES; run++) {
        launcher(new CapturingLaunchHost(), _ -> {})
            .launch(SandboxedPayloadRows.request(scratch, "listed-" + run, List.of("/bin/sh", "-c", "exit 0"), 0))
            .close();
      }
    } finally {
      launching.set(false);
      lister.join();
    }
    System.out.println("OBSERVED listings " + listings.get());

    assertThat(listings.get())
        .isPositive();
    assertThat(failures)
        .isEmpty();
  }

  @Test
  void forcedCallStraightAfterTheLaunchLeavesNoTaskOfTheSessionOnceWaitForReportsTheEnd() throws Exception {
    List<String> left = new ArrayList<>();
    for (int run = 0; run < LOOPS; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(SandboxedPayloadRows.request(scratch, "early-" + run, List.of("/bin/sh", "-c", "echo started; exec /bin/sleep " + token),
              0));
      long until = System.nanoTime() + run * 200_000L;
      while (System.nanoTime() - until < 0) {
        Thread.onSpinWait();
      }
      catchThrowable(process::destroyForcibly);
      boolean reported = process.waitFor(LEFT_LIMIT);
      List<String> live = nonZombieTasksCarrying(host.sessionId());
      if (!reported || !live.isEmpty()) {
        left.add("run " + run + " reported " + reported + ", live " + live);
      }
      process.close();
    }

    assertThat(left)
        .isEmpty();
  }

  @Test
  void unloadOfaLiveSessionAnswersCarryingAndItsDenyHolds() throws Exception {
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxLaunchRequest request = decoyRequest("carrying");
    SandboxedProcess process = launcher(host, _ -> {})
        .launch(request);
    Optional<String> kept;
    List<String> before;
    List<String> after;
    List<String> loaded;
    try {
      awaitLine(request.logFile()
          .toPath(), "decoy-denied");
      before = Files.readAllLines(request.logFile()
          .toPath());

      kept = AppArmorSessionPolicy.unload(host.sessionId(), SandboxTimeouts.defaults(), TestHostTools.SUDO);
      SandboxedPayloadRows.pause(Duration.ofSeconds(2));
      after = Files.readAllLines(request.logFile()
          .toPath());
      loaded = LinuxSessionState.wardenProfiles()
          .stream()
          .filter(profile -> profile.contains(host.sessionId()))
          .toList();
    } finally {
      process.close();
    }

    String decider = "warden-unload-decider: " + (initialPidNamespace() ? "D1" : "D");

    assertThat(kept)
        .hasValueSatisfying(why -> assertThat(why)
            .contains("exit 75", decider));
    assertThat(after.subList(before.size(), after.size()))
        .contains("decoy-denied")
        .doesNotContain("decoy-read", DECOY);
    assertThat(loaded)
        .hasSize(3);
  }

  @Test
  void rootRemovalUnderaLiveSessionLiftsItsDenies() throws Exception {
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxLaunchRequest request = decoyRequest("lifted");
    SandboxedProcess process = launcher(host, _ -> {})
        .launch(request);
    List<String> before;
    List<String> after;
    Set<String> labels = new LinkedHashSet<>();
    try {
      awaitLine(request.logFile()
          .toPath(), "decoy-denied");
      before = Files.readAllLines(request.logFile()
          .toPath());
      AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(host.sessionId());
      Path stubs = Files.writeString(scratch.resolve("stubs"), Stream.of(names.bwrapProfile(), names.unprivilegedProfile(),
              names.sessionProfile())
          .map(name -> "profile " + name + " {\n}\n")
          .reduce("", String::concat));

      DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/sbin/apparmor_parser", "-R",
          stubs.toString())));
      awaitLine(request.logFile()
          .toPath(), "decoy-read");
      after = Files.readAllLines(request.logFile()
          .toPath());
      for (long pid : ProcessHandle.of(process.pid())
          .map(handle -> handle.descendants()
              .map(ProcessHandle::pid)
              .toList())
          .orElse(List.of())) {
        labels.add(readQuietly(Path.of("/proc", String.valueOf(pid), "attr", "apparmor", "current")));
      }
    } finally {
      process.close();
    }

    assertThat(before)
        .contains("decoy-denied")
        .doesNotContain("decoy-read", DECOY);
    assertThat(after.subList(before.size(), after.size()))
        .contains("decoy-read", DECOY);
    assertThat(LinuxSessionState.wardenProfiles())
        .noneMatch(profile -> profile.contains(host.sessionId()));
    assertThat(labels)
        .anyMatch(label -> label.startsWith("unconfined"))
        .allMatch(label -> label.isEmpty() || label.startsWith("unconfined"));
  }

  private SandboxLaunchRequest decoyRequest(String name) throws IOException {
    Path root = Files.createDirectories(scratch.resolve(name));
    Path decoy = root.resolve("decoy.txt");
    Files.writeString(decoy, DECOY);
    Files.writeString(root.resolve("allowed.txt"), "allowed");
    return SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c",
        "while :; do if /bin/cat decoy.txt; then echo; echo decoy-read; else echo decoy-denied; fi;"
            + " /bin/cat allowed.txt >/dev/null 2>&1 && echo allowed-read; /bin/sleep 0.05; done"), 0,
        List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ), FilesystemRule.deny(RulePath.literal(decoy), "decoy",
            AccessKind.READ)));
  }

  private static boolean initialPidNamespace() throws IOException {
    return Files.readSymbolicLink(Path.of("/proc/self/ns/pid"))
        .toString()
        .equals("pid:[4026531836]");
  }

  @Test
  void forcedDestroyTimedIntoTheDestroysListingThrowsNothingAndNeitherDoesTheCloseAfterIt() throws IOException {
    List<String> thrown = new ArrayList<>();
    for (int race = 0; race < STOP_RACES; race++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(SandboxedPayloadRows.request(scratch, "beside-" + race,
          SandboxedPayloadRows.forkingSleepers(token), 0));
      process.destroy();
      SandboxedPayloadRows.pause(Duration.ofNanos(ThreadLocalRandom.current()
          .nextLong(0, 30_000_000)));

      Throwable byTheForcedCall = catchThrowable(process::destroyForcibly);
      Throwable byTheClose = catchThrowable(process::close);

      if (byTheForcedCall != null || byTheClose != null) {
        thrown.add("race " + race + " forced=" + byTheForcedCall + " close=" + byTheClose);
      }
      assertThat(liveTasksAfter(host.sessionId(), LEFT_LIMIT))
          .isEmpty();
    }

    assertThat(thrown)
        .isEmpty();
  }

  @Test
  void forcedDestroyBehindTheDestroysListingReturnsWithinItsListingAtThousandProcesses() throws Exception {
    List<Process> crowd = new ArrayList<>();
    List<String> measured = new ArrayList<>();
    long worstForcedMillis = 0;
    try {
      while (countProcesses() < 1000 && crowd.size() < 1100) {
        crowd.add(TestProcesses.start(List.of("/bin/sleep", token)));
      }
      for (int run = 0; run < 10; run++) {
        CapturingLaunchHost host = new CapturingLaunchHost();
        SandboxedProcess process = launcher(host, _ -> {})
            .launch(SandboxedPayloadRows.request(scratch, "crowd-" + run, List.of("/bin/sh", "-c",
                "trap '' TERM; /bin/sleep " + token + " & wait"), 0));
        long listingBegun = System.nanoTime();
        ProcessHandle.of(process.pid())
            .ifPresent(handle -> handle.descendants()
                .toList());
        final long listingMillis = Duration.ofNanos(System.nanoTime() - listingBegun)
            .toMillis();
        long destroyBegun = System.nanoTime();
        process.destroy();
        final long destroyMillis = Duration.ofNanos(System.nanoTime() - destroyBegun)
            .toMillis();
        SandboxedPayloadRows.pause(Duration.ofMillis(100 + run * 7L));
        long forcedBegun = System.nanoTime();
        process.destroyForcibly();
        long forcedMillis = Duration.ofNanos(System.nanoTime() - forcedBegun)
            .toMillis();
        process.close();
        worstForcedMillis = Math.max(worstForcedMillis, forcedMillis);
        measured.add("processes=" + countProcesses() + " listingMs=" + listingMillis + " destroyMs=" + destroyMillis
            + " forcedMs=" + forcedMillis);
      }
    } finally {
      crowd.forEach(Process::destroyForcibly);
    }
    System.out.println("OBSERVED listing beside a kill " + measured);

    assertThat(worstForcedMillis)
        .isLessThan(5000);
  }

  @Test
  void closeLeavesTheProxysUnixSocketNotAccepting() throws IOException {
    List<String> started = new ArrayList<>();
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxedProcess process = launcher(host, message -> {
      if (message.startsWith("proxy started unixDomainSocket=")) {
        started.add(message);
      }
    })
        .launch(request("listeners"));
    Path socket = Path.of(started.getFirst()
        .substring("proxy started unixDomainSocket=".length())
        .strip());
    boolean acceptedBefore = acceptsOn(socket);

    process.close();

    assertThat(acceptedBefore)
        .isTrue();
    assertThat(acceptsOn(socket))
        .isFalse();
  }

  @Test
  void destroyForciblyThenCloseLeavesNoLiveTaskCarryingTheSession() throws IOException {
    for (int loop = 0; loop < LOOPS; loop++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      List<String> reported = new ArrayList<>();
      BwrapSandboxedProcessLauncher launcher = launcher(host, reported::add);
      try (SandboxedProcess process = launcher.launch(request("killed-" + loop))) {
        process.destroyForcibly();
      }

      assertThat(liveTasksOf(host.sessionId()))
          .isEmpty();
      assertThat(reported)
          .noneMatch(message -> message.startsWith("kept sandbox session"));
      assertThat(LinuxSessionState.wardenProfiles())
          .noneMatch(profile -> profile.contains(host.sessionId()));
    }
  }

  @Test
  void payloadOfAnAbandonedSessionDiesToTheSweepBeforeItsProfileGoes() throws IOException {
    CapturingLaunchHost host = new CapturingLaunchHost();
    List<String> swept = new ArrayList<>();
    BwrapSandboxedProcessLauncher launcher = launcher(host, _ -> {});
    try (SandboxedProcess process = launcher.launch(request("abandoned"))) {
      assertThat(liveTasksOf(host.sessionId()))
          .isNotEmpty();
      BwrapSessionStore.abandon(host.session());

      BwrapSessionStore.sweep(swept::add, TestHostTools.SUDO);

      assertThat(swept)
          .contains("reclaimed abandoned sandbox session " + host.sessionId());
      assertThat(liveTasksOf(host.sessionId()))
          .isEmpty();
      assertThat(process.isAlive())
          .isFalse();
    }
  }

  @Test
  void secondClassLoadersSweepThenAnotherJvmsLeaveTheLiveSessionRunning() throws Exception {
    CapturingLaunchHost host = new CapturingLaunchHost();
    BwrapSandboxedProcessLauncher launcher = launcher(host, _ -> {});
    try (SandboxedProcess process = launcher.launch(request("owned"));
        URLClassLoader second = isolatedLoader()) {
      Method sweep = second.loadClass(BwrapSessionStore.class.getName())
          .getDeclaredMethod("sweep", Consumer.class, Path.class);
      sweep.setAccessible(true);
      Consumer<String> ignored = _ -> {};
      sweep.invoke(null, ignored, TestHostTools.linux()
          .sudo());

      String other = probe(List.of(), "sweep");

      assertThat(other)
          .doesNotContain(host.sessionId());
      assertThat(process.isAlive())
          .isTrue();
      assertThat(liveTasksOf(host.sessionId()))
          .isNotEmpty();
    }
  }

  @Test
  void scanInPidNamespaceKeepingTheOldProcRefusesByNameWithoutTheStall() throws IOException {
    String output = probe(List.of("/usr/bin/sudo", "-n", "/usr/bin/unshare", "--pid", "--fork", "--kill-child"), "scan");

    assertThat(output)
        .contains("/self names ", " is not the JVM's own");
    assertThat(Long.parseLong(output.lines()
        .filter(line -> line.startsWith("ms="))
        .findFirst()
        .orElseThrow()
        .substring("ms=".length())))
        .isLessThan(SessionProcesses.BOUND.toMillis());
  }

  @Test
  void closeInJvmThatIsPidOneUnloadsPastTheInitItNeverReaps() throws IOException {
    String output = "";
    try {
      output = probe(List.of("/usr/bin/sudo", "-n", "/usr/bin/unshare", "--pid", "--fork", "--mount-proc", "--kill-child"),
          "launch-kill-close", Files.createDirectories(scratch.resolve("pid-one"))
              .toString());

      assertThat(output)
          .contains("waited true", "closed ")
          .doesNotContain("kept sandbox session");
      String sessionId = output.lines()
          .filter(line -> line.startsWith("closed "))
          .findFirst()
          .orElseThrow()
          .substring("closed ".length());
      assertThat(LinuxSessionState.wardenProfiles())
          .noneMatch(profile -> profile.contains(sessionId));
    } finally {
      Optional<String> named = firstSessionNamedIn(output);
      if (named.isPresent()) {
        LeftSessions.end(named.get());
      }
    }
  }

  private static Optional<String> firstSessionNamedIn(String output) {
    return output.lines()
        .filter(line -> line.startsWith("report ") || line.startsWith("closed "))
        .map(SESSION_ID::matcher)
        .filter(Matcher::find)
        .map(Matcher::group)
        .findFirst();
  }

  @Test
  void payloadLaunchedFromThreadThatEndsRunsToItsOwnExit() throws Exception {
    for (int loop = 0; loop < LOOPS; loop++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      BwrapSandboxedProcessLauncher launcher = launcher(host, _ -> {});
      List<String> payload = List.of("/bin/sh", "-c", "sleep 1; exit 7");
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "ending-" + loop, payload, 0);
      List<SandboxedProcess> launched = new CopyOnWriteArrayList<>();
      Thread launching = new Thread(() -> launched.add(launcher.launch(request)));

      launching.start();
      launching.join();

      try (SandboxedProcess process = launched.getFirst()) {
        assertThat(process.waitFor(PROBE_LIMIT))
            .isTrue();
        assertThat(process.exitCode())
            .contains(7);
      }
    }
  }

  @Test
  void liveWorkerUnderZombieLeaderCountsUntilTheCloseEndsIt() throws Exception {
    Path root = Files.createDirectories(scratch.resolve("zombie-leader"));
    Path program = ServiceRoutes.compile(root, "worker", WORKER_OUTLIVES_ITS_LEADER, "-pthread");
    CapturingLaunchHost host = new CapturingLaunchHost();
    BwrapSandboxedProcessLauncher launcher = launcher(host, _ -> {});
    SandboxLaunchRequest request = SandboxLaunchRequest.command(program.toString())
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve("zombie-leader.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.literal(program), "the payload", AccessKind.READ, AccessKind.EXECUTE))
        .build();
    SandboxedProcess process = launcher.launch(request);
    try {
      long leader = awaitZombieLeaderWithLiveWorker(host.sessionId(), scratch.resolve("zombie-leader.log"));
      SessionProcesses neverKilling = new SessionProcesses(Path.of("/proc"), ProcessHandle.current()
          .pid(), _ -> Optional.of(() -> {}), Duration.ofMillis(200));

      assertThat(neverKilling.scan(host.sessionId())
          .reason())
          .satisfies(why -> assertThat(why)
              .containsPattern("pid " + leader + "\\b"));
    } finally {
      process.close();
    }

    assertThat(liveTasksOf(host.sessionId()))
        .isEmpty();
  }

  @Test
  void startBlockedInTheKernelIsRefusedAtItsBoundOneQueuedBehindItAtItsOwnAndLaterOneRuns() throws Exception {
    Path fifo = scratch.resolve("blocked.log");
    TestProcesses.run(List.of("/usr/bin/mkfifo", fifo.toString()));
    CapturingLaunchHost blockedHost = new CapturingLaunchHost();
    AtomicReference<Throwable> blockedOutcome = new AtomicReference<>();
    AtomicReference<Throwable> queuedOutcome = new AtomicReference<>();
    long[] tookMillis = new long[2];
    Thread blocked = launchingThread(blockedHost, "blocked", blockedOutcome, tookMillis, 0);
    blocked.start();
    SandboxedPayloadRows.pause(Duration.ofSeconds(1));
    Thread queued = launchingThread(new CapturingLaunchHost(), "queued", queuedOutcome, tookMillis, 1);
    queued.start();
    blocked.join(SessionProcessStarter.START_BOUND.plusSeconds(15));
    queued.join(Duration.ofSeconds(15));
    Thread drain = new Thread(() -> {
      try (var reader = Files.newInputStream(fifo)) {
        reader.transferTo(OutputStream.nullOutputStream());
      } catch (IOException failure) {
        System.out.println("OBSERVED blocked-start drain " + failure);
      }
    });
    drain.setDaemon(true);
    drain.start();
    String blockedSession = blockedHost.sessionId();
    long deadline = System.nanoTime() + Duration.ofSeconds(15)
        .toNanos();
    while ((hasLiveTasks(blockedSession) || isLoaded(blockedSession)) && System.nanoTime() < deadline) {
      SandboxedPayloadRows.pause(Duration.ofMillis(50));
    }

    assertThat(blockedOutcome.get())
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(queuedOutcome.get())
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(tookMillis[0])
        .isBetween(SessionProcessStarter.START_BOUND.toMillis(), SessionProcessStarter.START_BOUND.toMillis() + 5_000);
    assertThat(tookMillis[1])
        .isBetween(SessionProcessStarter.START_BOUND.toMillis(), SessionProcessStarter.START_BOUND.toMillis() + 5_000);
    assertThat(liveTasksOf(blockedSession))
        .isEmpty();
    assertThat(LinuxSessionState.wardenProfiles())
        .noneMatch(profile -> profile.contains(blockedSession));
    try (SandboxedProcess later = launcher(new CapturingLaunchHost(), _ -> {})
        .launch(SandboxedPayloadRows.request(scratch, "later", List.of("/bin/sh", "-c", "exit 7"), 0))) {
      assertThat(later.waitFor(Duration.ofSeconds(10)))
          .isTrue();
      assertThat(later.exitCode())
          .contains(7);
    }
  }

  @Test
  void namespaceInitHasNoTermHandlerSoTermSentToItAloneEndsNothingWhileTermToItsChildEndsTheSession() throws Exception {
    SandboxedProcess process = launcher(new CapturingLaunchHost(), _ -> {})
        .launch(request("init-term"));
    try {
      ProcessHandle init = awaitNamespaceInitWithChild(process.pid());
      String status = Files.readString(Path.of("/proc/" + init.pid() + "/status"));

      init.destroy();
      SandboxedPayloadRows.pause(Duration.ofMillis(500));

      assertThat(status)
          .containsPattern("(?m)^SigCgt:\\s*0+$");
      assertThat(init.isAlive())
          .isTrue();
      assertThat(process.isAlive())
          .isTrue();
      init.children()
          .forEach(ProcessHandle::destroy);
      assertThat(process.waitFor(Duration.ofSeconds(5)))
          .isTrue();
    } finally {
      process.close();
    }
  }

  @Test
  void closeStraightAfterTheLaunchReachesThePayloadOnceItIsForkedAndEndsWithinOneSecond() throws Exception {
    List<String> closes = new ArrayList<>();
    for (int run = 0; run < 20; run++) {
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "close-at-launch-" + run,
          List.of("/bin/sh", "-c", "trap 'exit 0' TERM; /bin/sleep " + token + " & wait"), 0);
      SandboxedProcess process = launcher(new CapturingLaunchHost(), _ -> {})
          .launch(request);
      long begun = System.nanoTime();
      process.close();
      closes.add("run " + run + " closeMs=" + Duration.ofNanos(System.nanoTime() - begun)
          .toMillis() + " exit=" + process.exitCode()
          .orElse(-1));
    }

    assertThat(closes)
        .allSatisfy(close -> assertThat(close)
            .matches("run \\d+ closeMs=\\d{1,3} exit=(0|143)"));
  }

  @Test
  void helperThePayloadStartsInsideItsTermTrapGetsNoTermFromTheClose() throws Exception {
    String helper = "/bin/sh -c \"trap \\\"echo helper-term; exit 0\\\" TERM; /bin/sleep 1; echo helper-done\"";
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "trap-helper", List.of("/bin/sh", "-c",
        "trap 'echo payload-term; " + helper + " & wait $!; exit 0' TERM; echo ready; /bin/sleep " + token + " & wait"), 0);
    Path log = scratch.resolve("trap-helper.log");
    SandboxedProcess process = launcher(new CapturingLaunchHost(), _ -> {})
        .launch(request);
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (!Files.readString(log)
        .contains("ready") && System.nanoTime() < deadline) {
      Thread.sleep(Duration.ofMillis(20));
    }

    process.close();

    assertThat(Files.readString(log))
        .contains("ready", "payload-term", "helper-done")
        .doesNotContain("helper-term");
    assertThat(process.exitCode())
        .contains(0);
  }

  @Test
  void closeAfterDestroySendsNoTermToHelperTheTrapStartedOnTheDestroysTerm() throws Exception {
    String helper = "/bin/sh -c \"trap \\\"echo helper-term; exit 0\\\" TERM; /bin/sleep 1; echo helper-done\"";
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "destroy-then-close", List.of("/bin/sh", "-c",
        "trap 'echo payload-term; " + helper + " & wait $!; exit 0' TERM; echo ready; /bin/sleep " + token + " & wait"), 0);
    Path log = scratch.resolve("destroy-then-close.log");
    SandboxedProcess process = launcher(new CapturingLaunchHost(), _ -> {})
        .launch(request);
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (!Files.readString(log)
        .contains("ready") && System.nanoTime() < deadline) {
      Thread.sleep(Duration.ofMillis(20));
    }
    process.destroy();
    while (!Files.readString(log)
        .contains("payload-term") && System.nanoTime() < deadline) {
      Thread.sleep(Duration.ofMillis(20));
    }

    process.close();

    assertThat(Files.readString(log))
        .contains("ready", "payload-term", "helper-done")
        .doesNotContain("helper-term");
    assertThat(process.exitCode())
        .contains(0);
  }

  @Test
  void closeInterruptedWhileItsReleaseRunsFinishesTheReleaseThrowsNothingAndKeepsTheStatus() throws Exception {
    List<String> problems = new ArrayList<>();
    int interruptedWhileClosing = 0;
    for (int run = 0; run < 200; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "interrupted-release-" + run,
          List.of("/bin/sh", "-c", "trap '/bin/sleep 0.6; exit 0' TERM; /bin/sleep " + token + " & wait"), 0);
      SandboxedProcess process = launcher(host, _ -> {})
          .launch(request);
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      final Path sessionRoot = host.session()
          .root();
      AtomicReference<Throwable> thrown = new AtomicReference<>();
      AtomicBoolean kept = new AtomicBoolean();
      AtomicBoolean closed = new AtomicBoolean();
      CountDownLatch sent = new CountDownLatch(1);
      Thread closer = Thread.ofPlatform()
          .start(() -> {
            thrown.set(catchThrowable(process::close));
            closed.set(true);
            awaitThroughInterrupts(sent);
            kept.set(Thread.currentThread()
                .isInterrupted());
          });
      SandboxedPayloadRows.pause(Duration.ofMillis(560 + 2L * (run % 70)));
      if (!closed.get()) {
        interruptedWhileClosing++;
      }
      closer.interrupt();
      sent.countDown();
      closer.join(Duration.ofSeconds(30));
      if (thrown.get() != null || !kept.get() || Files.exists(sessionRoot)) {
        problems.add("run " + run + " thrown=" + thrown.get() + " interruptKept=" + kept.get() + " sessionLeft="
            + Files.exists(sessionRoot));
      }
    }

    System.out.println("OBSERVED interrupted while closing " + interruptedWhileClosing + " of 200");

    assertThat(problems)
        .isEmpty();
  }

  @Test
  void destroyStraightAfterTheLaunchLeavesNoProcessOfTheSessionAlive() throws Exception {
    List<String> left = new ArrayList<>();
    for (int run = 0; run < 40; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "destroy-at-launch-" + run,
          List.of("/bin/sh", "-c", "trap 'exit 0' TERM; /bin/sleep " + token + " & wait"), 0);
      try (SandboxedProcess process = launcher(host, _ -> {})
          .launch(request)) {
        process.destroy();
        boolean ended = process.waitFor(Duration.ofSeconds(5));
        List<String> live = liveTasksOf(host.sessionId());
        if (!ended || !live.isEmpty()) {
          left.add("run " + run + " ended=" + ended + " tasks=" + live);
        }
      }
    }

    assertThat(left)
        .isEmpty();
  }

  @Test
  void childTheTrapShellForksRightAfterTheListingIsAskedWhileHelpersTheTrapStartsAreNot() throws Exception {
    String helper = "/bin/sh -c \"trap \\\"echo helper-term; exit 0\\\" TERM; /bin/sleep 0.6; echo helper-done\"";
    List<String> helperTerms = new ArrayList<>();
    List<String> unexpectedExits = new ArrayList<>();
    List<SlowClose> slow = new ArrayList<>();
    for (int pauseMillis : new int[] {1, 5}) {
      for (int run = 0; run < 40; run++) {
        String name = "trap-helpers-" + pauseMillis + "-" + run;
        SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c",
            "trap 'echo payload-term; " + helper + " & wait; exit 0' TERM; /bin/sleep " + token + " & wait"), 0);
        CapturingLaunchHost host = new CapturingLaunchHost();
        SandboxedProcess process = launcher(host, _ -> {})
            .launch(request);
        SandboxedPayloadRows.pause(Duration.ofMillis(pauseMillis));
        long begun = System.nanoTime();
        CountDownLatch closed = new CountDownLatch(1);
        List<Long> liveTokenChildren = new CopyOnWriteArrayList<>();
        Thread watcher = Thread.ofPlatform()
            .start(() -> liveTokenChildrenUnlessClosedWithin(closed, Duration.ofMillis(1500), liveTokenChildren));
        process.close();
        closed.countDown();
        long took = Duration.ofNanos(System.nanoTime() - begun)
            .toMillis();
        watcher.join();
        String log = Files.readString(scratch.resolve(name + ".log"));
        String close = name + " closeMs=" + took + " exit=" + process.exitCode() + " log=" + log.lines()
            .toList() + " reads=" + host.lastPidReads() + " candidates=" + host.followUpCandidates();
        if (log.contains("helper-term")) {
          helperTerms.add(close);
        }
        if (process.exitCode()
            .filter(exit -> exit == 0 || exit == 143 || exit == 137)
            .isEmpty()) {
          unexpectedExits.add(close);
        }
        if (took >= 1500) {
          slow.add(new SlowClose(close, token, host.followUpCandidates()
              .stream()
              .filter(candidate -> candidate.commandLine()
                  .endsWith(" " + token))
              .toList(), host.termDeliveries(), List.copyOf(liveTokenChildren)));
        }
      }
    }

    assertThat(helperTerms)
        .isEmpty();
    assertThat(unexpectedExits)
        .isEmpty();
    System.out.println("OBSERVED slow closes " + slow);

    SlowClose.requireWithinTheBudgetAndExplained(slow);
  }

  private void liveTokenChildrenUnlessClosedWithin(CountDownLatch closed, Duration within, List<Long> children) {
    try {
      if (!closed.await(within.toMillis(), TimeUnit.MILLISECONDS)) {
        ProcessHandle.allProcesses()
            .filter(handle -> handle.info()
                .commandLine()
                .filter(commandLine -> commandLine.endsWith(" " + token))
                .isPresent())
            .forEach(handle -> children.add(handle.pid()));
      }
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  @Test
  void lastPidReadOnTheKernelIsAtLeastThePidItJustHandedOut() throws Exception {
    Process forked = TestProcesses.start(List.of("/bin/true"));
    forked.waitFor();

    assertThat(ProcFsView.onThisHost()
        .lastPid()
        .orElse(-1))
        .isGreaterThanOrEqualTo(forked.pid());
  }

  @Test
  void listingAgainWhileNoInitIsVisibleBacksOffToTheLongestIntervalWithBoundedCpuAtThousandProcesses() throws Exception {
    Duration graceful = SandboxTimeouts.defaults()
        .gracefulShutdown();
    List<String> measured = new ArrayList<>();
    List<Integer> listings = new ArrayList<>();
    List<Long> cpuMillis = new ArrayList<>();
    List<Process> crowd = new ArrayList<>();
    try {
      for (long target : new long[] {1000, 1100}) {
        while (countProcesses() < target && crowd.size() < target + 100) {
          crowd.add(TestProcesses.start(List.of("/bin/sleep", token)));
        }
        long processes = countProcesses();
        List<Long> scanCpuNanos = relistingCpuAt(graceful);
        long cpu = TimeUnit.NANOSECONDS.toMillis(scanCpuNanos.stream()
            .mapToLong(Long::longValue)
            .sum());
        listings.add(scanCpuNanos.size() - 1);
        cpuMillis.add(cpu);
        measured.add("processes=" + processes + " fullListings=" + (scanCpuNanos.size() - 1) + " cpuMs=" + cpu + " worstScanCpuUs="
            + scanCpuNanos.stream()
                .mapToLong(Long::longValue)
                .max()
                .orElse(0) / 1000);
      }
    } finally {
      crowd.forEach(Process::destroyForcibly);
    }
    System.out.println("OBSERVED relisting " + measured);

    assertThat(listings)
        .allSatisfy(count -> assertThat(count)
            .isBetween(listingsToTheLongestInterval(), listingsScheduledWithin(graceful)));
    assertThat(cpuMillis)
        .allSatisfy(cpu -> assertThat(cpu)
            .isLessThanOrEqualTo(listingsScheduledWithin(graceful) * RELISTING_CPU_PER_LISTING_LIMIT_MS));
  }

  private List<Long> relistingCpuAt(Duration graceful) throws IOException {
    Process leaf = TestProcesses.start(List.of("/bin/sleep", token));
    try {
      ThreadMXBean threads = ManagementFactory.getThreadMXBean();
      List<Long> scanCpuNanos = new CopyOnWriteArrayList<>();
      ScriptedProcess nothingVisible = new ScriptedProcess(true, () -> {
        long begun = threads.getCurrentThreadCpuTime();
        List<ProcessHandle> listed = leaf.descendants()
            .toList();
        scanCpuNanos.add(threads.getCurrentThreadCpuTime() - begun);
        return listed.stream();
      });
      CloseRound.of(scratch, nothingVisible, graceful, ProcFsView.onThisHost())
          .close();
      return List.copyOf(scanCpuNanos);
    } finally {
      leaf.destroyForcibly();
    }
  }

  private static int listingsToTheLongestInterval() {
    int listings = 1;
    for (long interval = BeyondTheInit.FIRST_LISTING_INTERVAL_NANOS; interval < BeyondTheInit.LONGEST_LISTING_INTERVAL_NANOS;
        interval *= 2) {
      listings++;
    }
    return listings;
  }

  private static int listingsScheduledWithin(Duration graceful) {
    int listings = 0;
    long interval = BeyondTheInit.FIRST_LISTING_INTERVAL_NANOS;
    for (long due = interval; due <= graceful.toNanos(); due += interval) {
      listings++;
      interval = Math.min(interval * 2, BeyondTheInit.LONGEST_LISTING_INTERVAL_NANOS);
    }
    return listings;
  }

  private static long countProcesses() throws IOException {
    try (var entries = Files.list(Path.of("/proc"))) {
      return entries.filter(entry -> entry.getFileName()
              .toString()
              .chars()
              .allMatch(Character::isDigit))
          .count();
    }
  }

  private static ProcessHandle awaitNamespaceInitWithChild(long launched) throws InterruptedException {
    long deadline = System.nanoTime() + ZOMBIE_LEADER_LIMIT.toNanos();
    Optional<ProcessHandle> init = Optional.empty();
    while (System.nanoTime() < deadline) {
      init = ProcessHandle.of(launched)
          .stream()
          .flatMap(ProcessHandle::children)
          .filter(child -> child.children()
              .findAny()
              .isPresent())
          .findFirst();
      if (init.isPresent()) {
        return init.get();
      }
      Thread.sleep(Duration.ofMillis(20));
    }
    assertThat(init)
        .isPresent();
    return init.orElseThrow();
  }

  private Thread launchingThread(CapturingLaunchHost host, String name, AtomicReference<Throwable> outcome, long[] tookMillis, int slot) {
    return new Thread(() -> {
      long begun = System.nanoTime();
      outcome.set(catchThrowable(() -> launcher(host, _ -> {})
          .launch(SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", "/bin/sleep " + token), 0))
          .close()));
      tookMillis[slot] = Duration.ofNanos(System.nanoTime() - begun)
          .toMillis();
    });
  }

  private boolean hasLiveTasks(String sessionId) throws IOException {
    List<String> live = liveTasksOf(sessionId);
    return !live.isEmpty();
  }

  private static boolean isLoaded(String sessionId) throws IOException {
    return LinuxSessionState.wardenProfiles()
        .stream()
        .anyMatch(profile -> profile.contains(sessionId));
  }

  private static long awaitZombieLeaderWithLiveWorker(String sessionId, Path log) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + ZOMBIE_LEADER_LIMIT.toNanos();
    List<String> tasks = tasksOf(sessionId);
    Optional<Long> leader = zombieLeaderWithLiveWorker(tasks);
    while (leader.isEmpty() && System.nanoTime() < deadline) {
      Thread.sleep(Duration.ofMillis(20));
      tasks = tasksOf(sessionId);
      leader = zombieLeaderWithLiveWorker(tasks);
    }
    if (leader.isEmpty()) {
      System.out.println("OBSERVED zombie-leader payload log: " + Files.readString(log));
    }
    List<String> seen = tasks;
    assertThat(seen)
        .anySatisfy(task -> assertThat(isZombieLeaderWithLiveWorker(task, seen))
            .isTrue());
    return leader.orElseThrow();
  }

  private static List<String> tasksOf(String sessionId) throws IOException {
    return TestProcesses.run(List.of("/bin/ps", "-eLo", "stat=,label=,pid=,tid="))
        .output()
        .lines()
        .filter(line -> line.contains(sessionId))
        .map(String::strip)
        .toList();
  }

  private static Optional<Long> zombieLeaderWithLiveWorker(List<String> tasks) {
    return tasks.stream()
        .filter(task -> isZombieLeaderWithLiveWorker(task, tasks))
        .map(BwrapSessionReleaseEnforcementTest::columns)
        .map(task -> Long.valueOf(task[task.length - 2]))
        .findFirst();
  }

  private static boolean isZombieLeaderWithLiveWorker(String task, List<String> tasks) {
    String[] leader = columns(task);
    String pid = leader[leader.length - 2];
    return leader[0].startsWith("Z") && pid.equals(leader[leader.length - 1]) && tasks.stream()
        .map(BwrapSessionReleaseEnforcementTest::columns)
        .anyMatch(other -> other[other.length - 2].equals(pid) && !other[0].startsWith("Z"));
  }

  private static String[] columns(String task) {
    return task.split("\\s+");
  }

  private SandboxLaunchRequest tickingPayload(String name, Path root) throws IOException {
    String command = TICKING_MEMBER + " & while [ ! -e go ]; do /bin/sleep 0.01; done; exit 0";
    FilesystemRule markers = FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE);
    return SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", command), 0, List.of(markers));
  }

  static void awaitLine(Path log, String line) throws IOException {
    long deadline = System.nanoTime() + PROBE_LIMIT.toNanos();
    while (!Files.readAllLines(log)
        .contains(line)) {
      assertThat(System.nanoTime() - deadline)
          .isNegative();
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
    }
  }

  private static void awaitLines(Path log, String line, int count, Duration limit) throws IOException {
    long deadline = System.nanoTime() + limit.toNanos();
    while (Files.readAllLines(log)
        .stream()
        .filter(line::equals)
        .count() < count) {
      assertThat(System.nanoTime() - deadline)
          .isNegative();
      SandboxedPayloadRows.pause(Duration.ofMillis(2));
    }
  }

  static long startOf(long pid) {
    return ProcStat.read(Path.of("/proc"), pid)
        .orElseThrow()
        .startTicks();
  }

  static boolean stillRuns(long pid, long started) {
    return ProcStat.read(Path.of("/proc"), pid)
        .filter(stat -> !stat.ended() && stat.startTicks() == started)
        .isPresent();
  }

  static long initOf(long outer) throws IOException {
    NamespaceInit namespaceInit = new NamespaceInit(Path.of("/proc"));
    String children = readQuietly(Path.of("/proc", String.valueOf(outer), "task", String.valueOf(outer), "children"));
    for (String child : children.split("\\s+")) {
      if (!child.isEmpty() && namespaceInit.is(Long.parseLong(child))) {
        return Long.parseLong(child);
      }
    }
    throw new IllegalStateException("bwrap pid " + outer + " has no namespace init child");
  }

  private static void awaitExited(Process outer) {
    long deadline = System.nanoTime() + PROBE_LIMIT.toNanos();
    while (outer.isAlive()) {
      assertThat(System.nanoTime() - deadline)
          .isNegative();
      Thread.onSpinWait();
    }
  }

  static void awaitOuterEnd(long outer) {
    long deadline = System.nanoTime() + PROBE_LIMIT.toNanos();
    while (ProcessHandle.of(outer)
        .map(ProcessHandle::isAlive)
        .orElse(false)) {
      assertThat(System.nanoTime() - deadline)
          .isNegative();
      Thread.onSpinWait();
    }
  }

  private static List<String> nonZombieTasksCarrying(String sessionId) throws IOException {
    List<String> live = new ArrayList<>();
    try (DirectoryStream<Path> processes = Files.newDirectoryStream(Path.of("/proc"), entry -> entry.getFileName()
        .toString()
        .chars()
        .allMatch(Character::isDigit))) {
      for (Path process : processes) {
        try (DirectoryStream<Path> tasks = Files.newDirectoryStream(process.resolve("task"))) {
          for (Path task : tasks) {
            String label = readQuietly(task.resolve("attr")
                .resolve("apparmor")
                .resolve("current"));
            Optional<ProcStat> stat = ProcStat.parse(readQuietly(task.resolve("stat")));
            if (label.contains(sessionId) && stat.isPresent() && !stat.get()
                .ended()) {
              live.add(task + " " + stat.get()
                  .state() + " " + label);
            }
          }
        } catch (IOException gone) {
          continue;
        }
      }
    }
    return live;
  }

  private static String readQuietly(Path file) {
    try {
      return Files.readString(file, StandardCharsets.ISO_8859_1)
          .strip();
    } catch (IOException unreadable) {
      return "";
    }
  }

  private SandboxLaunchRequest request(String name) throws IOException {
    return SandboxedPayloadRows.request(scratch, name, SandboxedPayloadRows.forkingSleepers(token), 0);
  }

  private static BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host, Consumer<String> diagnostics) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), diagnostics, host);
  }

  private static boolean acceptsOn(Path socket) {
    try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      return probe.connect(UnixDomainSocketAddress.of(socket));
    } catch (IOException refused) {
      return false;
    }
  }

  private List<String> liveTasksAfter(String sessionId, Duration limit) throws IOException {
    long deadline = System.nanoTime() + limit.toNanos();
    List<String> live = liveTasksOf(sessionId);
    while (!live.isEmpty() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      live = liveTasksOf(sessionId);
    }
    return live;
  }

  private List<String> liveTasksOf(String sessionId) throws IOException {
    return TestProcesses.run(List.of("/bin/ps", "-eLo", "stat=,pid=,tid=,label=,args="))
        .output()
        .lines()
        .filter(line -> line.contains(sessionId) || line.contains(token))
        .filter(line -> !line.contains("/bin/ps"))
        .filter(line -> !line.strip()
            .startsWith("Z"))
        .toList();
  }

  private static String probe(List<String> wrapper, String... arguments) throws IOException {
    List<String> command = new ArrayList<>(wrapper);
    if (!wrapper.isEmpty()) {
      command.addAll(List.of("/usr/bin/setpriv", "--reuid=" + id("-u"), "--regid=" + id("-g"), "--init-groups", "/usr/bin/env",
          "HOME=" + System.getProperty("user.home"), "PATH=" + System.getenv("PATH")));
    }
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), SessionScanProbe.class
        .getName()));
    command.addAll(List.of(arguments));
    return TestProcesses.completed(TestProcesses.start(command), PROBE_LIMIT, command)
        .output();
  }

  private static String id(String flag) throws IOException {
    return TestProcesses.run(List.of("/usr/bin/id", flag))
        .output()
        .strip();
  }

  private static URLClassLoader isolatedLoader() throws IOException {
    List<URL> urls = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path")
        .split(File.pathSeparator)) {
      urls.add(Path.of(entry)
          .toUri()
          .toURL());
    }
    return new URLClassLoader(urls.toArray(URL[]::new), ClassLoader.getPlatformClassLoader());
  }

  private static void awaitThroughInterrupts(CountDownLatch latch) {
    boolean interrupted = false;
    while (true) {
      try {
        latch.await();
        break;
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
