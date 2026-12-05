package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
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
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class SetupStopEnforcementTest {

  private static final int RUNS = 20;
  private static final int MOUNTS = 1000;
  private static final int SAMPLED_RUNS = 10;
  private static final int VARIANT_RUNS = 5;
  private static final int INIT_ALONE_RUNS = 3;
  private static final int BUSY_MOUNTS = 2900;
  private static final int HOGS = 8;
  private static final long SAMPLED_TICKS = 20;
  private static final String ACCEPTED_MARKER = "accepted, marker";
  private static final Duration INIT_LIMIT = Duration.ofSeconds(30);
  private static final Duration BEFORE_THE_STOP = Duration.ofMillis(50);
  private static final Duration HELD = Duration.ofSeconds(12);
  private static final Duration SHORT_HOLD = Duration.ofSeconds(3);
  private static final Duration POLICY_HOLD = Duration.ofSeconds(5);
  private static final Duration LAUNCHER_AHEAD = Duration.ofMillis(300);
  private static final Duration BOUND = Duration.ofSeconds(5);
  private static final Duration FLOOR = SandboxTimeouts.MINIMUM_PAYLOAD_START;
  private static final Duration LONGEST_STEP = Duration.ofMillis(250);
  private static final Duration REFUSAL_MARGIN = Duration.ofSeconds(3);
  private static final Duration PROBE_LIMIT = Duration.ofSeconds(180);
  private static final Duration PRIVILEGED = SandboxTimeouts.DEFAULT_PRIVILEGED_COMMAND;

  @TempDir
  private Path scratch;
  private int launches;

  @Test
  void stopOfTheLaunchersJobBeforeBwrapStartsHoldsTheLaunchRunsNoPayloadUnlessAcceptedAndLeavesNothing() throws Exception {
    List<String> wrong = new ArrayList<>();
    Map<String, Integer> outcomes = new TreeMap<>();
    for (String signal : List.of("STOP", "TSTP")) {
      SetupStop stop = new SetupStop(signal, SetupStopTrigger.BEFORE_BWRAP, SetupStopScope.JOB, HELD, BOUND, PRIVILEGED, MOUNTS);
      outcomes.putAll(stopped(stop, RUNS, wrong));
    }
    System.out.println("OBSERVED job stopped " + HELD.toSeconds() + " s against a bound of " + BOUND.toSeconds() + " s before bwrap"
        + " started " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("STOP " + ACCEPTED_MARKER, "TSTP " + ACCEPTED_MARKER);
  }

  @Test
  void stopOfTheLaunchersJobOnceTheCaptureSampledTheBusyInitForLongerThanPayloadStartIsAcceptedWithItsPayloadAfterTheContinue()
      throws Exception {
    SetupStop stop = new SetupStop("STOP", SetupStopTrigger.INIT_AT_TWENTY_TICKS, SetupStopScope.JOB,
        HELD, BOUND, PRIVILEGED, BUSY_MOUNTS);

    assertThat(stoppedUnderHogs(stop, SAMPLED_RUNS))
        .containsOnlyKeys("STOP " + ACCEPTED_MARKER);
  }

  @Test
  void stopOfTheLaunchersJobOnceSampledIsAcceptedWithItsPayloadWhenTheLauncherContinuesBeforeTheRestOfItsJob() throws Exception {
    SetupStop stop = new SetupStop("STOP", SetupStopTrigger.INIT_AT_TWENTY_TICKS, SetupStopScope.JOB_LAUNCHER_CONTINUED_FIRST, HELD,
        BOUND, PRIVILEGED, BUSY_MOUNTS);

    assertThat(stoppedUnderHogs(stop, VARIANT_RUNS))
        .containsOnlyKeys("STOP " + ACCEPTED_MARKER);
  }

  @Test
  void stopOfTheLaunchersJobOnceSampledForLongerThanPayloadStartAtItsFloorIsAcceptedWithItsPayload() throws Exception {
    SetupStop stop = new SetupStop("STOP", SetupStopTrigger.INIT_AT_TWENTY_TICKS, SetupStopScope.JOB, SHORT_HOLD, FLOOR, PRIVILEGED,
        BUSY_MOUNTS);

    assertThat(stoppedUnderHogs(stop, VARIANT_RUNS))
        .containsOnlyKeys("STOP " + ACCEPTED_MARKER);
  }

  @Test
  void tstpOfTheLaunchersJobOnceSampledLeavesTheInitSettingUpAndIsAcceptedWithItsPayload() throws Exception {
    SetupStop stop = new SetupStop("TSTP", SetupStopTrigger.INIT_AT_TWENTY_TICKS, SetupStopScope.JOB,
        HELD, BOUND, PRIVILEGED, BUSY_MOUNTS);

    assertThat(stoppedUnderHogs(stop, VARIANT_RUNS))
        .containsOnlyKeys("TSTP " + ACCEPTED_MARKER);
  }

  @Test
  void stopOfTheInitAloneWhileTheLauncherSamplesIsRefusedForNoProgressWithNoPayload() throws Exception {
    SetupStop stop = new SetupStop("STOP", SetupStopTrigger.INIT_AT_TWENTY_TICKS, SetupStopScope.INIT_ALONE, Duration.ZERO, BOUND,
        PRIVILEGED, BUSY_MOUNTS);
    List<String> wrong = new ArrayList<>();

    Map<String, Integer> outcomes = stopped(stop, INIT_ALONE_RUNS, wrong);
    System.out.println("OBSERVED " + stop + " " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("STOP refused, no progress, no marker");
  }

  @Test
  void stopOfTheLaunchersJobDuringItsPolicyLoadForLongerThanPrivilegedCommandIsAcceptedWithItsPayloadAfterTheContinue()
      throws Exception {
    SetupStop stop = new SetupStop("STOP", SetupStopTrigger.DURING_POLICY_LOAD, SetupStopScope.JOB, POLICY_HOLD,
        SandboxTimeouts.DEFAULT_PAYLOAD_START, SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND, BUSY_MOUNTS);
    List<String> wrong = new ArrayList<>();

    Map<String, Integer> outcomes = stopped(stop, SAMPLED_RUNS, wrong);
    System.out.println("OBSERVED " + stop + " " + outcomes);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("STOP " + ACCEPTED_MARKER);
  }

  private Map<String, Integer> stoppedUnderHogs(SetupStop stop, int runs) throws IOException, InterruptedException {
    List<String> wrong = new ArrayList<>();
    Map<String, Integer> outcomes;
    List<Process> hogs = hogs();
    try {
      outcomes = stopped(stop, runs, wrong);
    } finally {
      hogs.forEach(Process::destroyForcibly);
      for (Process hog : hogs) {
        hog.waitFor(5, TimeUnit.SECONDS);
      }
    }
    System.out.println("OBSERVED " + stop + " " + outcomes);
    assertThat(wrong)
        .isEmpty();
    return outcomes;
  }

  private Map<String, Integer> stopped(SetupStop stop, int runs, List<String> wrong) throws IOException, InterruptedException {
    Map<String, Integer> outcomes = new TreeMap<>();
    for (int run = 0; run < runs; run++) {
      outcomes.merge(stop.signal() + " " + stoppedDuringTheSetup(stop, stop.signal() + " run " + run, wrong), 1, Integer::sum);
    }
    return outcomes;
  }

  private String stoppedDuringTheSetup(SetupStop stop, String run, List<String> wrong) throws IOException, InterruptedException {
    Path probeScratch = Files.createDirectories(scratch.resolve("launch-" + launches++));
    String java = String.join(" ", Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), SetupStopProbe.class.getName(),
        probeScratch.toString(), String.valueOf(stop.mounts()), String.valueOf(stop.bound()
            .toSeconds()), String.valueOf(stop.privileged()
            .toSeconds()), SetupStopProbe.NONE, SetupStopProbe.NONE);
    List<String> command = List.of("/usr/bin/script", "-q", "-e", "-c", "/bin/bash -mc '" + java + " & wait -f $!'", "/dev/null");
    Process probe = TestProcesses.start(command);
    Thread watchdog = ProbeTrees.endedAfter(probe, PROBE_LIMIT);
    String group = null;
    String outcome = null;
    long stoppedAt = 0;
    long outcomeAt = 0;
    try {
      BufferedReader lines = new BufferedReader(new InputStreamReader(probe.getInputStream(), StandardCharsets.UTF_8));
      for (String read = lines.readLine(); read != null; read = lines.readLine()) {
        String line = read.strip();
        System.out.println("PROBE " + line);
        if (line.startsWith(SetupStopProbe.GROUP)) {
          group = line.substring(SetupStopProbe.GROUP.length());
        }
        if (line.equals(SetupStopProbe.LAUNCHING) && group != null) {
          stoppedAt = stopAndResume(stop, group, run, wrong);
        }
        if (line.startsWith(SetupStopProbe.OUTCOME)) {
          outcome = line.substring(SetupStopProbe.OUTCOME.length());
          outcomeAt = System.nanoTime();
        }
      }
      if (!probe.waitFor(PROBE_LIMIT.toSeconds(), TimeUnit.SECONDS)) {
        wrong.add(run + " probe did not end");
      }
    } finally {
      watchdog.interrupt();
      ProbeTrees.end(probe);
    }
    if (outcome == null) {
      wrong.add(run + " gave no outcome");
      return "no outcome";
    }
    long took = Long.parseLong(outcome.replaceFirst("^\\S+ ms=(\\d+) .*$", "$1"));
    if (took < stop.held()
        .toMillis()) {
      wrong.add(run + " returned in " + took + " ms, under the " + stop.held()
          .toMillis() + " ms the stop held: " + outcome);
    }
    if (stop.scope() == SetupStopScope.INIT_ALONE) {
      Duration refusedAfter = Duration.ofNanos(outcomeAt - stoppedAt);
      if (refusedAfter.compareTo(stop.bound()
          .minus(LONGEST_STEP)) < 0 || refusedAfter.compareTo(stop.bound()
          .plus(LONGEST_STEP)
          .plus(REFUSAL_MARGIN)) > 0) {
        wrong.add(run + " was decided " + refusedAfter + " after the init alone was stopped, against a bound of " + stop.bound());
      }
    }
    boolean marker = outcome.contains(" marker=true");
    boolean accepted = outcome.startsWith("accepted");
    if (accepted != marker) {
      wrong.add(run + " " + outcome);
    }
    String session = outcome.substring(outcome.lastIndexOf(" session=") + " session=".length());
    if (!session.equals("none") && SessionEndLimitProbe.carriers(session) != SandboxEndScanKind.EMPTY) {
      wrong.add(run + " left a carrier of session " + session);
    }
    return kindOf(accepted, outcome) + (marker ? ", marker" : ", no marker");
  }

  private static String kindOf(boolean accepted, String outcome) {
    if (accepted) {
      return "accepted";
    }
    if (outcome.contains("its CPU time did not change")) {
      return "refused, no progress";
    }
    if (outcome.contains("(SandboxTimeouts.setupCeiling)")) {
      return "refused, ceiling";
    }
    if (outcome.contains("did not wait on bwrap's command process")) {
      return "refused waiting for the init";
    }
    if (outcome.contains("started no pid-namespace init")) {
      return "refused before the init";
    }
    if (outcome.contains("Privileged command timed out")) {
      return "refused, privileged command timed out";
    }
    return "refused other";
  }

  private static long stopAndResume(SetupStop stop, String group, String run, List<String> wrong) throws IOException, InterruptedException {
    if (stop.when() == SetupStopTrigger.BEFORE_BWRAP) {
      SandboxedPayloadRows.pause(BEFORE_THE_STOP);
    } else if (stop.when() == SetupStopTrigger.INIT_AT_TWENTY_TICKS) {
      awaitTheSampledInit(group, wrong, run);
    } else {
      awaitThePolicyLoad(group, wrong, run);
    }
    Optional<InitSample> beforeTheStop = initSample(group);
    System.out.println("OBSERVED before the STOP " + run + " init " + beforeTheStop);
    long stoppedAt = System.nanoTime();
    if (stop.scope() == SetupStopScope.INIT_ALONE) {
      if (beforeTheStop.isEmpty() || !signal(stop.signal(), String.valueOf(beforeTheStop.get()
          .pid()))) {
        wrong.add(run + " could not stop the init alone");
      }
      return stoppedAt;
    }
    if (!signal(stop.signal(), "-" + group) || !jobStopped(group)) {
      wrong.add(run + " did not stop group " + group);
    }
    SandboxedPayloadRows.pause(stop.held());
    Optional<InitSample> beforeTheContinue = initSample(group);
    System.out.println("OBSERVED before the CONT " + run + " init wchan " + initWchan(group) + " init " + beforeTheContinue);
    if (stop.scope() == SetupStopScope.JOB_LAUNCHER_CONTINUED_FIRST) {
      if (!signal("CONT", group)) {
        wrong.add(run + " could not continue the launcher " + group);
      }
      SandboxedPayloadRows.pause(LAUNCHER_AHEAD);
    }
    if (!signal("CONT", "-" + group)) {
      wrong.add(run + " could not continue group " + group);
    }
    if (stop.when() == SetupStopTrigger.INIT_AT_TWENTY_TICKS) {
      requireTheInitFollowedItsSignal(stop.signal(), beforeTheStop, beforeTheContinue, run, wrong);
    }
    return stoppedAt;
  }

  private static void requireTheInitFollowedItsSignal(String signal, Optional<InitSample> beforeTheStop,
      Optional<InitSample> beforeTheContinue, String run, List<String> wrong) {
    if (beforeTheStop.isEmpty() || beforeTheContinue.isEmpty()) {
      wrong.add(run + " lost its init: before the stop " + beforeTheStop + ", before the continue " + beforeTheContinue);
      return;
    }
    boolean held = beforeTheContinue.get()
        .state() == 'T';
    boolean moved = beforeTheContinue.get()
        .cpuTicks() > beforeTheStop.get()
        .cpuTicks();
    if (signal.equals("STOP") && !held) {
      wrong.add(run + " left the init running through the stop: " + beforeTheContinue.get());
    }
    if (signal.equals("TSTP") && (held || !moved)) {
      wrong.add(run + " held the init's CPU through a TSTP: " + beforeTheStop.get() + " then " + beforeTheContinue.get());
    }
  }

  private static void awaitTheSampledInit(String group, List<String> wrong, String run) {
    long deadline = System.nanoTime() + INIT_LIMIT.toNanos();
    Optional<InitSample> init = initSample(group);
    while (init.filter(sample -> sample.cpuTicks() >= SAMPLED_TICKS)
        .isEmpty() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
      init = initSample(group);
    }
    if (init.filter(sample -> sample.cpuTicks() >= SAMPLED_TICKS)
        .isEmpty()) {
      wrong.add(run + " saw no init with " + SAMPLED_TICKS + " ticks within " + INIT_LIMIT + ": " + init);
    }
  }

  private static void awaitThePolicyLoad(String group, List<String> wrong, String run) {
    long deadline = System.nanoTime() + INIT_LIMIT.toNanos();
    while (!parsingUnder(Long.parseLong(group)) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(1));
    }
    if (!parsingUnder(Long.parseLong(group))) {
      wrong.add(run + " saw no apparmor_parser under the launcher within " + INIT_LIMIT);
    }
  }

  private static boolean parsingUnder(long pid) {
    Path process = Path.of("/proc", String.valueOf(pid));
    try {
      if (Files.readString(process.resolve("comm"))
          .strip()
          .equals("apparmor_parser")) {
        return true;
      }
      List<Long> children = new ArrayList<>();
      try (Stream<Path> tasks = Files.list(process.resolve("task"))) {
        for (Path task : tasks.toList()) {
          for (String child : Files.readString(task.resolve("children"))
              .strip()
              .split("\\s+")) {
            if (!child.isEmpty()) {
              children.add(Long.parseLong(child));
            }
          }
        }
      }
      return children.stream()
          .anyMatch(SetupStopEnforcementTest::parsingUnder);
    } catch (IOException | UncheckedIOException gone) {
      return false;
    }
  }

  private static Optional<Path> initOf(String group) {
    return ProcessHandle.of(Long.parseLong(group))
        .stream()
        .flatMap(ProcessHandle::descendants)
        .map(handle -> Path.of("/proc", String.valueOf(handle.pid())))
        .filter(SetupStopEnforcementTest::namesAnInit)
        .findFirst();
  }

  private static boolean namesAnInit(Path proc) {
    try {
      String[] pids = Files.readAllLines(proc.resolve("status"))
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

  private static Optional<InitSample> initSample(String group) {
    Optional<Path> init = initOf(group);
    return init.flatMap(proc -> {
      try {
        String stat = Files.readString(proc.resolve("stat"));
        String[] fields = stat.substring(stat.lastIndexOf(')') + 2)
            .split(" ");
        return Optional.of(new InitSample(Long.parseLong(proc.getFileName()
            .toString()), fields[0].charAt(0), Long.parseLong(fields[11]) + Long.parseLong(fields[12])));
      } catch (IOException gone) {
        return Optional.empty();
      }
    });
  }

  private static String initWchan(String group) {
    Optional<Path> init = initOf(group);
    return init.map(proc -> {
      try {
        return Files.readString(proc.resolve("wchan"))
            .strip();
      } catch (IOException gone) {
        return "unreadable";
      }
    })
        .orElse("no init");
  }

  private static List<Process> hogs() throws IOException {
    int cpus = Runtime.getRuntime()
        .availableProcessors();
    List<Process> hogs = new ArrayList<>();
    for (int hog = 0; hog < HOGS; hog++) {
      hogs.add(TestProcesses.start(List.of("/usr/bin/taskset", "-c", String.valueOf(hog % cpus), "/bin/sh", "-c", "while :; do :;"
          + " done")));
    }
    return hogs;
  }

  private static boolean signal(String signal, String target) throws IOException, InterruptedException {
    Process kill = TestProcesses.start(List.of("/bin/kill", "-s", signal, "--", target));
    return kill.waitFor(5, TimeUnit.SECONDS) && kill.exitValue() == 0;
  }

  private static boolean jobStopped(String group) throws IOException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (System.nanoTime() - deadline < 0) {
      String stat = Files.readString(Path.of("/proc", group, "stat"));
      if (stat.charAt(stat.lastIndexOf(')') + 2) == 'T') {
        return true;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
    }
    return false;
  }
}
