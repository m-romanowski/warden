package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class SetupProgressEnforcementTest {

  private static final int RUNS = 3;
  private static final int MOUNTS = 2900;
  private static final int HOGS = 8;
  private static final int STARVING_HOGS = 16;
  private static final String MARKER = "ran";
  private static final Duration SMALL_BOUND = Duration.ofSeconds(5);
  private static final Duration SMALLEST_BOUND = Duration.ofSeconds(1);
  private static final Duration SMALL_CEILING = Duration.ofSeconds(3);
  private static final Duration MARGIN = Duration.ofSeconds(10);
  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final Duration LONGER_THAN_A_WAKE = Duration.ofSeconds(30);
  private static final Duration WAKE_CEILING = Duration.ofSeconds(75);
  private static final Duration LONGEST_STEP = Duration.ofMillis(250);
  private static final Duration LONGEST_STARVED_GAP = Duration.ofMillis(617);
  private static final Duration CAPTURE_HOLD = Duration.ofSeconds(1);
  private static final Duration STARVED_LIMIT = Duration.ofSeconds(120);
  private static final Duration STARVED_REFUSAL = SMALL_BOUND.multipliedBy(LONGEST_STARVED_GAP.toMillis())
      .dividedBy(LONGEST_STEP.toMillis())
      .plus(MARGIN);

  @TempDir
  private Path scratch;
  private int launches;
  private int servers;
  private final List<Duration> largestGaps = new ArrayList<>();
  private final List<Duration> captureGaps = new ArrayList<>();

  @Test
  void setupThatKeepsTheInitBusyPastSmallPayloadStartIsAcceptedWithItsPayload() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    List<Process> hogs = hogs();
    try {
      for (int run = 0; run < RUNS; run++) {
        outcomes.merge(launched(SandboxTimeouts.defaults()
            .withPayloadStart(SMALL_BOUND), declaredMounts(), SMALL_BOUND, wrong), 1, Integer::sum);
      }
    } finally {
      stop(hogs);
    }
    System.out.println("OBSERVED busy setup of " + MOUNTS + " mounts against payloadStart " + SMALL_BOUND + " " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("accepted, marker");
  }

  @Test
  void setupWhoseInitWaitsOnFuseServerThatNeverAnswersIsRefusedAtPayloadStartWithNoPayload() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.merge(onFuseSource(StallingServer.STALL, SandboxTimeouts.defaults()
          .withPayloadStart(SMALL_BOUND), Duration.ZERO, SMALL_BOUND.plus(MARGIN), "run " + run, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED setup stalled on a FUSE server against payloadStart " + SMALL_BOUND + " " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused, no progress, no marker, stalled");
  }

  @Test
  void setupWhoseFuseSourceAnswersEveryCallerIsAcceptedWithItsPayload() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.merge(onFuseSource(StallingServer.ANSWER, SandboxTimeouts.defaults()
          .withPayloadStart(SMALL_BOUND), Duration.ZERO, SMALL_BOUND.plus(MARGIN), "run " + run, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED setup on a FUSE server answering every caller " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("accepted, marker, answered the init's lookup");
  }

  @Test
  void setupWhoseInitWaitsOnFuseServerThatAnswersEveryTwentySecondsIsRefusedForNoProgressAtPayloadStart() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.merge(onFuseSource(StallingServer.EVERY_TWENTY_SECONDS, SandboxTimeouts.defaults()
          .withPayloadStart(LONGER_THAN_A_WAKE)
          .withSetupCeiling(WAKE_CEILING), LONGER_THAN_A_WAKE, WAKE_CEILING, "run " + run, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED setup on a FUSE server answering every 20 s against payloadStart " + LONGER_THAN_A_WAKE + " "
        + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused, no progress, no marker, delayed");
  }

  @Test
  void setupStalledOnFuseServerWhileTheLauncherIsStarvedIsRefusedAtPayloadStartStretchedByItsSamplingGapsWithNoPayload()
      throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    List<Process> hogs = hogs(STARVING_HOGS);
    try {
      for (int run = 0; run < RUNS; run++) {
        outcomes.merge(starved(true, true, "run " + run, wrong), 1, Integer::sum);
      }
    } finally {
      stop(hogs);
    }
    System.out.println("OBSERVED setup stalled on a FUSE server, launcher under SCHED_IDLE and " + STARVING_HOGS + " hogs " + outcomes);
    System.out.println("OBSERVED largest sampling gaps of the starved launcher " + largestGaps);
    System.out.println("OBSERVED widest gaps of the capture's readings, the launcher stopped for " + CAPTURE_HOLD + " once sampled "
        + captureGaps);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused, no progress, no marker, stalled");
  }

  @Test
  void setupStalledOnFuseServerWhileTheLauncherRunsUnstarvedCountsAllOfItsWallTimeAndIsRefusedAtPayloadStartWithNoPayload()
      throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.merge(starved(true, false, "run " + run, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED setup stalled on a FUSE server, launcher unstarved " + outcomes);
    System.out.println("OBSERVED widest gaps of the unstarved capture's readings " + captureGaps);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused, no progress, no marker, stalled");
  }

  @Test
  void busySetupWhileTheLauncherIsStarvedIsAcceptedWithItsPayload() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    List<Process> hogs = hogs(STARVING_HOGS);
    try {
      for (int run = 0; run < RUNS; run++) {
        outcomes.merge(starved(false, true, "run " + run, wrong), 1, Integer::sum);
      }
    } finally {
      stop(hogs);
    }
    System.out.println("OBSERVED busy setup of " + MOUNTS + " mounts, launcher under SCHED_IDLE and " + STARVING_HOGS + " hogs "
        + outcomes);
    System.out.println("OBSERVED largest sampling gaps of the starved launcher " + largestGaps);
    System.out.println("OBSERVED widest gaps of the capture's readings, the launcher stopped for " + CAPTURE_HOLD + " once sampled "
        + captureGaps);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("accepted, marker");
  }

  @Test
  void setupThatKeepsTheInitBusyPastSmallSetupCeilingIsRefusedNamingTheCeiling() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    List<Process> hogs = hogs();
    try {
      for (int run = 0; run < RUNS; run++) {
        long began = System.nanoTime();
        String outcome = launched(SandboxTimeouts.defaults()
            .withPayloadStart(SMALLEST_BOUND)
            .withSetupCeiling(SMALL_CEILING), declaredMounts(), Duration.ZERO, wrong);
        Duration took = Duration.ofNanos(System.nanoTime() - began);
        if (took.compareTo(SMALL_CEILING) < 0 || took.compareTo(SMALL_CEILING.plus(MARGIN)) > 0) {
          wrong.add("run " + run + " took " + took + " for " + outcome);
        }
        outcomes.merge(outcome, 1, Integer::sum);
      }
    } finally {
      stop(hogs);
    }
    System.out.println("OBSERVED busy setup of " + MOUNTS + " mounts against setupCeiling " + SMALL_CEILING + " " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused, ceiling, no marker");
  }

  private String launched(SandboxTimeouts timeouts, List<Path> mounts, Duration atLeast, List<String> wrong) throws IOException {
    String name = "progress-" + launches++;
    Path root = Files.createDirectories(scratch.resolve(name));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > " + MARKER + "; exit 3")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve(name + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE))
        .timeouts(timeouts);
    mounts.forEach(builder::mountReadOnly);
    Path marker = root.resolve(MARKER);
    long began = System.nanoTime();
    String outcome;
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {})
        .launch(builder.build())) {
      Duration took = Duration.ofNanos(System.nanoTime() - began);
      if (took.compareTo(atLeast) < 0) {
        wrong.add(name + " returned in " + took + ", under the " + atLeast + " its setup had to take");
      }
      process.waitFor(END_LIMIT);
      outcome = "accepted";
    } catch (SandboxEstablishmentException refused) {
      String message = refused.getMessage();
      outcome = refusalOf(message);
    }
    return outcome + (Files.exists(marker) ? ", marker" : ", no marker");
  }

  private String onFuseSource(String mode, SandboxTimeouts timeouts, Duration earliest, Duration latest, String run, List<String> wrong)
      throws IOException, InterruptedException {
    Path served = Files.createDirectories(scratch.resolve("fuse-" + servers++));
    Optional<StallingServer> server = StallingServer.serving(scratch, served, ProcessHandle.current()
        .pid(), mode, wrong);
    if (server.isEmpty()) {
      return "no server";
    }
    try {
      long began = System.nanoTime();
      String outcome = launched(timeouts, List.of(served.resolve("dir")), Duration.ZERO, wrong);
      Duration took = Duration.ofNanos(System.nanoTime() - began);
      if (took.compareTo(earliest) < 0 || took.compareTo(latest) > 0) {
        wrong.add(run + " took " + took + " for " + outcome + ", outside " + earliest + " to " + latest);
      }
      if (mode.equals(StallingServer.STALL)) {
        return outcome + server.get()
            .stalledNow();
      }
      if (mode.equals(StallingServer.EVERY_TWENTY_SECONDS)) {
        return outcome + server.get()
            .delayedNow();
      }
      System.out.println("OBSERVED " + run + " answered " + server.get()
          .answered());
      return outcome + server.get()
          .answeredTheInitsLookupNow();
    } finally {
      server.get()
          .end();
    }
  }

  private String starved(boolean stalled, boolean starving, String run, List<String> wrong) throws IOException, InterruptedException {
    Path probeScratch = Files.createDirectories(scratch.resolve("starved-" + launches++));
    Path served = Files.createDirectories(probeScratch.resolve("served"));
    Path go = probeScratch.resolve("go");
    Process probe = TestProcesses.start(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), SetupStopProbe.class.getName(),
        probeScratch.toString(), String.valueOf(stalled ? 0 : MOUNTS), String.valueOf(SMALL_BOUND.toSeconds()),
        String.valueOf(SandboxTimeouts.DEFAULT_PRIVILEGED_COMMAND.toSeconds()), stalled ? served.resolve("dir")
            .toString() : SetupStopProbe.NONE, stalled ? go.toString() : SetupStopProbe.NONE, SetupStopProbe.NONE));
    Thread watchdog = ProbeTrees.endedAfter(probe, STARVED_LIMIT);
    BufferedReader lines = new BufferedReader(new InputStreamReader(probe.getInputStream(), StandardCharsets.UTF_8));
    Optional<StallingServer> server = Optional.empty();
    String outcome = null;
    long initAt = 0;
    long outcomeAt = 0;
    long launcher = 0;
    try {
      for (String line = lines.readLine(); line != null; line = lines.readLine()) {
        System.out.println("PROBE " + line);
        if (line.startsWith(SetupStopProbe.PID)) {
          launcher = Long.parseLong(line.substring(SetupStopProbe.PID.length()));
        }
        if (line.startsWith(SetupStopProbe.PID) && stalled) {
          server = StallingServer.serving(probeScratch, served, launcher, wrong);
          Files.createFile(go);
        }
        if (line.equals(SetupStopProbe.LAUNCHING)) {
          initAt = onceTheInitAppears(launcher, starving, run, wrong);
        }
        if (line.equals(SetupStopProbe.SAMPLING) && starving) {
          holdTheSamplingLauncher(launcher, run, wrong);
        }
        if (line.startsWith(SetupStopProbe.OUTCOME)) {
          outcome = line.substring(SetupStopProbe.OUTCOME.length());
          outcomeAt = System.nanoTime();
        }
      }
      if (!probe.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS)) {
        wrong.add(run + " probe did not end");
      }
    } finally {
      watchdog.interrupt();
      ProbeTrees.end(probe);
      if (server.isPresent()) {
        server.get()
            .end();
      }
    }
    if (outcome == null) {
      wrong.add(run + " gave no outcome");
      return "no outcome";
    }
    Duration decided = Duration.ofNanos(outcomeAt - initAt);
    Duration latest = starving ? STARVED_REFUSAL : SMALL_BOUND.plus(MARGIN);
    if (stalled && (decided.compareTo(SMALL_BOUND.minus(LONGEST_STEP)) < 0 || decided.compareTo(latest) > 0)) {
      wrong.add(run + " was decided " + decided + " after its init appeared, outside " + SMALL_BOUND.minus(LONGEST_STEP) + " to "
          + latest + ": " + outcome);
    }
    largestGaps.add(Duration.ofMillis(Long.parseLong(outcome.replaceFirst("^.* gap-ms=(\\d+) .*$", "$1"))));
    captureGaps.add(Duration.ofMillis(Long.parseLong(outcome.replaceFirst("^.* capture-gap-ms=(\\d+) .*$", "$1"))));
    long counted = Long.parseLong(outcome.replaceFirst("^.* counted-ms=(\\d+) .*$", "$1"));
    long wall = Long.parseLong(outcome.replaceFirst("^.* wall-ms=(\\d+) .*$", "$1"));
    if (starving && counted >= wall) {
      wrong.add(run + " counted " + counted + " ms of " + wall + " ms of wall time, so no gap of its capture passed a step: " + outcome);
    }
    if (!starving && counted != wall) {
      wrong.add(run + " counted " + counted + " ms of " + wall + " ms of wall time unstarved, so a gap of its capture passed a step: "
          + outcome);
    }
    String kind = outcome.startsWith("accepted") ? "accepted" : refusalOf(outcome);
    return kind + (outcome.contains(" marker=true") ? ", marker" : ", no marker") + (stalled ? server.map(StallingServer::stalledNow)
        .orElse(", no server") : "");
  }

  private static long onceTheInitAppears(long launcher, boolean starving, String run, List<String> wrong) throws IOException {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (ProcessHandle.of(launcher)
        .stream()
        .flatMap(ProcessHandle::descendants)
        .noneMatch(SetupProgressEnforcementTest::namesAnInit) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
    }
    long appeared = System.nanoTime();
    if (starving && TestProcesses.run(List.of("/usr/bin/chrt", "-a", "-i", "-p", "0", String.valueOf(launcher)))
        .exitCode() != 0) {
      wrong.add(run + " could not move the launcher to SCHED_IDLE");
    }
    return appeared;
  }

  private static void holdTheSamplingLauncher(long launcher, String run, List<String> wrong) throws IOException {
    if (TestProcesses.run(List.of("/bin/kill", "-s", "STOP", "--", String.valueOf(launcher)))
        .exitCode() != 0) {
      wrong.add(run + " could not stop the launcher");
    }
    SandboxedPayloadRows.pause(CAPTURE_HOLD);
    if (TestProcesses.run(List.of("/bin/kill", "-s", "CONT", "--", String.valueOf(launcher)))
        .exitCode() != 0) {
      wrong.add(run + " could not continue the launcher");
    }
  }

  private static boolean namesAnInit(ProcessHandle handle) {
    try {
      String[] pids = Files.readAllLines(Path.of("/proc", String.valueOf(handle.pid()), "status"))
          .stream()
          .filter(line -> line.startsWith("NSpid:"))
          .findFirst()
          .orElse("NSpid:")
          .substring("NSpid:".length())
          .strip()
          .split("\\s+");
      return pids.length > 1 && pids[pids.length - 1].equals("1");
    } catch (IOException gone) {
      return false;
    }
  }

  private static String refusalOf(String message) {
    if (message.contains("(SandboxTimeouts.setupCeiling)")) {
      return "refused, ceiling";
    }
    if (message.contains("its CPU time did not change for")) {
      return "refused, no progress";
    }
    if (message.contains("started no pid-namespace init within")) {
      return "refused before the init";
    }
    return "refused: " + message;
  }

  private List<Path> declaredMounts() throws IOException {
    Path base = scratch.resolve("mounts");
    List<Path> mounts = new ArrayList<>();
    for (int mount = 0; mount < MOUNTS; mount++) {
      mounts.add(Files.createDirectories(base.resolve("m" + mount))
          .toRealPath());
    }
    return mounts;
  }

  private static List<Process> hogs() throws IOException {
    return hogs(HOGS);
  }

  private static List<Process> hogs(int count) throws IOException {
    int cpus = Runtime.getRuntime()
        .availableProcessors();
    List<Process> hogs = new ArrayList<>();
    for (int hog = 0; hog < count; hog++) {
      hogs.add(TestProcesses.start(List.of("/usr/bin/taskset", "-c", String.valueOf(hog % cpus), "/bin/sh", "-c", "while :; do :;"
          + " done")));
    }
    return hogs;
  }

  private static void stop(List<Process> processes) throws InterruptedException {
    processes.forEach(Process::destroyForcibly);
    for (Process process : processes) {
      process.waitFor(5, TimeUnit.SECONDS);
    }
  }
}
