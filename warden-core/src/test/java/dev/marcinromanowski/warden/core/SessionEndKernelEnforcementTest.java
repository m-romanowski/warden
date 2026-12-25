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
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import dev.marcinromanowski.warden.probe.ModulePathLauncherProbe;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
@Tag("session-sweep")
class SessionEndKernelEnforcementTest {

  private static final int CLOSE_ATTEMPTS = 10;
  private static final long CLOSE_MARGIN_MS = 1000;
  private static final Duration PROBE_LIMIT = Duration.ofSeconds(180);
  private static final int MEASURED_RUNS = 40;
  private static final int LIVE_K_MINIMUM = 17;
  private static final int PROBE_RUNS = 5;
  private static final int SIGKILL_BIT = 1 << 8;
  private static final long CLOSE_ON_EXEC = 02000000;
  private static final String HELD_PAYLOAD = "/bin/sh -c 'echo ready; while :; do echo x >> ticks; done' & while [ ! -e go ]; do"
      + " /bin/sleep 0.01; done; exit 0";

  private final String token = SandboxedPayloadRows.token();

  @TempDir
  private Path scratch;

  @Test
  void forcedDestroyAloneAtTheDescriptorLimitEndsTheSessionThroughItsPidfd() throws IOException {
    for (int run = 0; run < PROBE_RUNS; run++) {
      assertThat(probe("forced", "forced-" + run))
          .isEqualTo("run forced=returned waitFor=true pidfdKills=[SENT] left=EMPTY");
    }
  }

  @Test
  void closeAloneAtTheDescriptorLimitReturnsWithinTheGracefulWaitAndLeavesNothing() throws IOException {
    List<String> measured = measuredCloses("close", SessionEndLimitProbe.FAILED_LISTING, true);

    assertThat(measured)
        .hasSize(PROBE_RUNS)
        .allSatisfy(result -> assertThat(number(result, "closeMs"))
            .isLessThan(number(result, "gracefulMs")));
  }

  @Test
  void closeAloneWithOneFreeDescriptorListsNothingAndReturnsWithinTheGracefulWaitAndOneSecondAndLeavesNothing() throws IOException {
    List<String> measured = measuredCloses("closeWithOneFree", "0", false);

    assertThat(measured)
        .hasSize(PROBE_RUNS);
  }

  private List<String> measuredCloses(String mode, String firstListing, boolean everySettledRunMeasures) throws IOException {
    List<String> measured = new ArrayList<>();
    List<String> notMeasuring = new ArrayList<>();
    for (int attempt = 0; measured.size() < PROBE_RUNS && attempt < CLOSE_ATTEMPTS; attempt++) {
      String result = probe(mode, mode + "-" + attempt);
      List<String> kind = result.contains(" settled=true firstListing=" + firstListing + " ") ? measured : notMeasuring;
      kind.add(result);
    }
    System.out.println("OBSERVED " + mode + " measured " + measured + " not measuring " + notMeasuring);

    for (List<String> results : List.of(measured, notMeasuring)) {
      assertThat(results)
          .allSatisfy(result -> assertThat(result)
              .startsWith("run closed=returned ")
              .endsWith(" left=EMPTY"))
          .allSatisfy(result -> assertThat(number(result, "closeMs"))
              .isLessThanOrEqualTo(number(result, "gracefulMs") + CLOSE_MARGIN_MS));
    }
    if (everySettledRunMeasures) {
      assertThat(notMeasuring)
          .allSatisfy(result -> assertThat(result)
              .contains(" settled=false "));
    }
    return measured;
  }

  @Test
  void everyPathAtTheDescriptorLimitLoadsNoClassOfItsClassPathOnceTheLimitIsReached() throws IOException {
    String classPath = classPathWithTheCoreJar();
    String endedRefusal = "none";
    String named = "none";
    Map<String, List<String>> loadedAtTheLimit = new TreeMap<>();
    for (String mode : SessionEndLimitProbe.AT_THE_LIMIT) {
      Path classes = scratch.resolve(mode + ".classes");
      List<String> command = List.of(java(), "--enable-native-access=ALL-UNNAMED", "-Xlog:class+load=info:file=" + classes, "-cp",
          classPath, SessionEndLimitProbe.class.getName(), mode, scratch.toString(), "classes-" + mode);
      String result = resultOf(command);
      loadedAtTheLimit.put(mode + " " + result.startsWith("run "), betweenTheMarkers(Files.readAllLines(classes)));
      if (mode.equals("endedRefusal")) {
        endedRefusal = result;
      }
      if (mode.equals("unlabelledEnd")) {
        named = result;
      }
    }
    System.out.println("OBSERVED loaded at the limit " + loadedAtTheLimit);

    assertThat(loadedAtTheLimit)
        .allSatisfy((mode, loaded) -> assertThat(loaded)
            .isEmpty())
        .containsOnlyKeys(SessionEndLimitProbe.AT_THE_LIMIT.stream()
            .map(mode -> mode + " true")
            .toList());
    assertThat(endedRefusal)
        .contains(" noPayload=true ");
    assertThat(named)
        .contains(" named=true ");
  }

  @Test
  void launchLoadsNoClassOfItsOwnBetweenTheStartOfItsSandboxAndItsReturn() throws IOException {
    Path classes = scratch.resolve("launch-window.classes");
    String result = resultOf(List.of(java(), "--enable-native-access=ALL-UNNAMED", "-Xlog:class+load=info:file=" + classes, "-cp",
        classPathWithTheCoreJar(), SessionEndLimitProbe.class.getName(), "launchWindow", scratch.toString(), "launch-window"));
    List<String> loaded = between(Files.readAllLines(classes), LaunchStarted.class, LaunchReturned.class)
        .stream()
        .filter(line -> line.contains(" source: file:" + System.getProperty("warden.coreJar")))
        .toList();
    System.out.println("OBSERVED loaded in the launch window " + loaded);

    assertThat(result)
        .isEqualTo("run launched");
    assertThat(loaded)
        .isEmpty();
  }

  @Test
  void outerKilledBeforeCaptureAtTheDescriptorLimitIsRefusedAndLeavesNothing() throws IOException {
    for (int run = 0; run < PROBE_RUNS; run++) {
      String result = probe("killedBeforeCapture", "killed-" + run);

      assertThat(result)
          .startsWith("run thrown=SandboxEstablishmentException ")
          .endsWith(" left=EMPTY");
    }
  }

  @Test
  void descriptorsExhaustedBetweenTheStartAndTheCaptureRefuseWithinOneSecondNamingEmfile() throws IOException {
    for (int run = 0; run < PROBE_RUNS; run++) {
      String result = probe("exhaustedCapture", "exhausted-" + run);

      assertThat(result)
          .contains(" settled=true thrown=SandboxEstablishmentException emfile=true left=EMPTY");
      assertThat(number(result, "refusedMs"))
          .isLessThan(1000);
    }
  }

  @Test
  void descriptorsExhaustedRightBeforeThePidfdOpenRefuseNamingEmfile() throws IOException {
    for (int run = 0; run < PROBE_RUNS; run++) {
      assertThat(probe("exhaustedOpen", "open-" + run))
          .isEqualTo("run thrown=SandboxEstablishmentException emfile=true left=EMPTY");
    }
  }

  @Test
  void freshJvmBuildsTheUnconfirmedEndAtTheDescriptorLimitOnceTheLauncherWasConstructed() throws IOException {
    assertThat(probe("preload", "preload"))
        .isEqualTo("run built=SandboxEndUnconfirmedException");
  }

  @Test
  void linuxLauncherIsRefusedAtConstructionUnlessNativeAccessIsEnabled() throws IOException {
    String refused = "run construct=THREW " + SandboxEstablishmentException.class.getName() + ": warden ends a Linux sandbox"
        + " through a pidfd of its init and needs native access";

    assertThat(construct(List.of()))
        .startsWith(refused)
        .contains("--enable-native-access=ALL-UNNAMED");
    assertThat(construct(List.of("--illegal-native-access=deny")))
        .startsWith(refused);
    assertThat(construct(List.of("--illegal-native-access=allow")))
        .startsWith(refused);
    assertThat(construct(List.of("--enable-native-access=ALL-UNNAMED")))
        .isEqualTo("run construct=constructed");
  }

  @Test
  void launcherOnTheModulePathConstructsWithNativeAccessGrantedToItsModuleName() throws IOException {
    String coreJar = System.getProperty("warden.coreJar");
    String classPath = Arrays.stream(System.getProperty("java.class.path")
            .split(File.pathSeparator))
        .filter(entry -> !entry.contains("/warden-core/build/classes/java/main") && !entry.equals(coreJar))
        .collect(Collectors.joining(File.pathSeparator));
    List<String> command = List.of(java(), "--module-path", coreJar, "--add-modules", "dev.marcinromanowski.warden.core",
        "--enable-native-access=dev.marcinromanowski.warden.core", "-cp", classPath, ModulePathLauncherProbe.class.getName());

    assertThat(resultOf(command))
        .isEqualTo("run construct=constructed module=dev.marcinromanowski.warden.core");
  }

  @Test
  void initHeldPastTheOutersEndIsAliveUntilItsPidfdReadsAndTheCloseEndsIt() throws Exception {
    List<String> wrong = new ArrayList<>();
    int held = 0;
    for (int run = 0; run < MEASURED_RUNS / 4; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxLaunchRequest request = markedRequest("held-" + run, HELD_PAYLOAD);
      SandboxedProcess process = launcher(host)
          .launch(request);
      Process hog = null;
      try {
        BwrapSessionReleaseEnforcementTest.awaitLine(request.logFile()
            .toPath(), "ready");
        long init = BwrapSessionReleaseEnforcementTest.initOf(process.pid());
        final long started = BwrapSessionReleaseEnforcementTest.startOf(init);
        hog = holding(init);
        Files.createFile(scratch.resolve("held-" + run)
            .resolve("go"));
        BwrapSessionReleaseEnforcementTest.awaitOuterEnd(process.pid());
        boolean alive = process.isAlive();
        if (BwrapSessionReleaseEnforcementTest.stillRuns(init, started)) {
          held++;
          if (!alive) {
            wrong.add("run " + run + " held init counted as ended");
          }
        }
        Throwable closed = catchThrowable(process::close);
        if (closed != null || SessionEndLimitProbe.carriers(host.sessionId()) != SandboxEndScanKind.EMPTY
            || BwrapSessionReleaseEnforcementTest.stillRuns(init, started)) {
          wrong.add("run " + run + " close threw " + closed + " or left the session running");
        }
      } finally {
        stop(hog);
        catchThrowable(process::close);
      }
    }
    System.out.println("OBSERVED held " + held + " of " + MEASURED_RUNS / 4);

    assertThat(wrong)
        .isEmpty();
    assertThat(held)
        .isPositive();
  }

  @Test
  void outerKilledAfterTheCaptureWithoutTheParentDeathSignalIsDecidedAtTheByteLeavesNothingAndLiveInitsAreSeen() throws Exception {
    List<String> wrong = new ArrayList<>();
    int liveK = 0;
    int refusedAtTheByte = 0;
    for (int run = 0; run < MEASURED_RUNS; run++) {
      boolean[] live = new boolean[1];
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.after(outer -> {
        long init;
        try {
          init = BwrapSessionReleaseEnforcementTest.initOf(outer.pid());
        } catch (IOException unreadable) {
          throw new IllegalStateException(unreadable);
        }
        outer.destroyForcibly();
        awaitEnd(outer);
        live[0] = aliveWithNoKillPending(init);
      })
          .startingThrough(FastExitKernelEnforcementTest::withoutTheParentDeathSignal);
      try (SandboxedProcess process = launcher(host)
          .launch(markedRequest("k-" + run, SessionEndLimitProbe.TICKING_PAYLOAD))) {
        Throwable closed = catchThrowable(process::close);
        if (closed != null) {
          wrong.add("run " + run + " close threw " + closed);
        }
      } catch (SandboxEstablishmentException refused) {
        if (!refused.getMessage()
            .startsWith("writing the byte that lets the payload go to the gate of bwrap pid " + host.outer()
                .pid() + " failed")) {
          wrong.add("run " + run + " was refused before the byte: " + refused.getMessage());
        }
        refusedAtTheByte++;
      }
      if (live[0]) {
        liveK++;
      }
      if (SessionEndLimitProbe.carriers(host.sessionId()) != SandboxEndScanKind.EMPTY) {
        wrong.add("run " + run + " left the session running");
      }
    }
    System.out.println("OBSERVED live K " + liveK + " of " + MEASURED_RUNS + ", refused at the byte " + refusedAtTheByte);

    assertThat(wrong)
        .isEmpty();
    assertThat(liveK)
        .isGreaterThanOrEqualTo(LIVE_K_MINIMUM);
  }

  @Test
  void initEndedBeforeItsPidfdIsOpenedEndsTheLaunchAsKilledOrRefusesItNamingEsrchAndLeavesNothing() throws IOException {
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.openingThrough(real -> SeamedCaptureLaunchHost.opening(real, (pid, open) -> {
      ProcessHandle.of(pid)
          .ifPresent(ProcessHandle::destroyForcibly);
      awaitGone(pid);
      return open.get();
    }));
    String outcome;
    try {
      SandboxedProcess process = launcher(host)
          .launch(markedRequest("esrch", SessionEndLimitProbe.TICKING_PAYLOAD));
      outcome = "ended=" + process.waitFor(Duration.ofSeconds(5)) + " exit=" + process.exitCode()
          .orElse(-1);
      process.close();
    } catch (SandboxEstablishmentException refused) {
      outcome = refused.getMessage()
          .contains("(ESRCH)") ? "refused naming ESRCH" : "refused: " + refused.getMessage();
    }

    assertThat(outcome)
        .isIn("ended=true exit=137", "refused naming ESRCH");
    assertThat(SessionEndLimitProbe.carriers(host.sessionId()))
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(LinuxSessionState.wardenProfiles())
        .noneMatch(profile -> profile.contains(host.sessionId()));
  }

  @Test
  void pidfdReadsReadableOnlyOnceEveryMemberOfTheNamespaceIsGoneOrZombie() throws Exception {
    PidfdBinding binding = LinuxSessionEnds.onThisJvm()
        .binding();
    List<String> early = new ArrayList<>();
    for (int run = 0; run < MEASURED_RUNS / 2; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxLaunchRequest request = markedRequest("order-" + run, "for each in 1 2 3 4 5; do /bin/sleep " + token + " & done;"
          + " echo ready; wait");
      SandboxedProcess process = launcher(host)
          .launch(request);
      try {
        BwrapSessionReleaseEnforcementTest.awaitLine(request.logFile()
            .toPath(), "ready");
        long init = BwrapSessionReleaseEnforcementTest.initOf(process.pid());
        List<Long> members = ProcessHandle.of(init)
            .orElseThrow()
            .descendants()
            .map(ProcessHandle::pid)
            .toList();
        int descriptor = (int) binding.open(init);
        try {
          assertThat(binding.sendSignal(descriptor, 9))
              .isZero();
          while (binding.poll(descriptor, 0) <= 0) {
            Thread.onSpinWait();
          }
          members.stream()
              .filter(SessionEndKernelEnforcementTest::runsUnreaped)
              .forEach(member -> early.add("member " + member + " of init " + init));
        } finally {
          binding.close(descriptor);
        }
      } finally {
        catchThrowable(process::close);
      }
    }

    assertThat(early)
        .isEmpty();
  }

  @Test
  void bwrapsChildrenNameOnlyTheNamespaceInit() throws Exception {
    for (int run = 0; run < PROBE_RUNS; run++) {
      CapturingLaunchHost host = new CapturingLaunchHost();
      SandboxLaunchRequest request = markedRequest("children-" + run, SessionEndLimitProbe.TICKING_PAYLOAD);
      SandboxedProcess process = launcher(host)
          .launch(request);
      try {
        BwrapSessionReleaseEnforcementTest.awaitLine(request.logFile()
            .toPath(), "ready");
        long init = BwrapSessionReleaseEnforcementTest.initOf(process.pid());

        assertThat(Files.readString(Path.of("/proc", String.valueOf(process.pid()), "task", String.valueOf(process.pid()), "children"))
            .strip())
            .isEqualTo(String.valueOf(init));
      } finally {
        process.close();
      }
    }
  }

  @Test
  void releaseScanCarriersAreTheOuterAndTheTasksOfItsNamespace() throws Exception {
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxLaunchRequest request = markedRequest("carriers", "/bin/sleep " + token + " & /bin/sleep " + token + " & echo ready; wait");
    SandboxedProcess process = launcher(host)
        .launch(request);
    try {
      BwrapSessionReleaseEnforcementTest.awaitLine(request.logFile()
          .toPath(), "ready");
      long init = BwrapSessionReleaseEnforcementTest.initOf(process.pid());
      Path namespace = Files.readSymbolicLink(Path.of("/proc", String.valueOf(init), "ns", "pid"));
      Set<Long> before = new TreeSet<>(inNamespace(namespace));
      final SandboxEndScanOutcome seen = new SessionProcesses(Path.of("/proc"), ProcessHandle.current()
          .pid(), _ -> Optional.of(() -> {}), Duration.ofMillis(200))
          .scan(host.sessionId());
      Set<Long> after = new TreeSet<>(inNamespace(namespace));
      Set<Long> throughout = new TreeSet<>(before);
      throughout.retainAll(after);
      throughout.add(process.pid());
      Set<Long> ever = new TreeSet<>(before);
      ever.addAll(after);
      ever.add(process.pid());

      assertThat(seen.pids())
          .containsAll(throughout);
      assertThat(ever)
          .containsAll(seen.pids());
    } finally {
      process.close();
    }
  }

  @Test
  void sessionPidfdIsOpenedCloseOnExecWhereAnInheritedDescriptorIsNot() throws Exception {
    PidfdBinding binding = LinuxSessionEnds.onThisJvm()
        .binding();
    Process target = TestProcesses.start(List.of("/bin/sleep", token));
    try {
      int descriptor = (int) binding.open(target.pid());
      try {
        long pidfdFlags = descriptorFlags(Path.of("/proc/self/fdinfo", String.valueOf(descriptor)));
        long inheritedFlags = descriptorFlags(Path.of("/proc", String.valueOf(target.pid()), "fdinfo", "0"));

        assertThat(pidfdFlags & CLOSE_ON_EXEC)
            .isNotZero();
        assertThat(inheritedFlags & CLOSE_ON_EXEC)
            .isZero();
      } finally {
        binding.close(descriptor);
      }
    } finally {
      target.destroyForcibly();
    }
  }

  private static long descriptorFlags(Path fdinfo) throws IOException {
    return Long.parseLong(Files.readAllLines(fdinfo)
        .stream()
        .filter(line -> line.startsWith("flags:"))
        .findFirst()
        .orElseThrow()
        .substring("flags:".length())
        .strip(), 8);
  }

  private String probe(String mode, String name) throws IOException {
    return probe(mode, List.of(name));
  }

  private String probe(String mode, List<String> arguments) throws IOException {
    List<String> command = new ArrayList<>(List.of(java(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty(
        "java.class.path"), SessionEndLimitProbe.class.getName(), mode, scratch.toString()));
    command.addAll(arguments);
    return resultOf(command);
  }

  private static String construct(List<String> flags) throws IOException {
    List<String> command = new ArrayList<>(List.of(java()));
    command.addAll(flags);
    command.addAll(List.of("-cp", System.getProperty("java.class.path"), SessionEndLimitProbe.class.getName(), "construct"));
    return resultOf(command);
  }

  private static String resultOf(List<String> command) throws IOException {
    SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command), PROBE_LIMIT, command);
    System.out.println(child.output());
    return child.output()
        .lines()
        .filter(line -> line.startsWith("run "))
        .findFirst()
        .orElse("no result, exit " + child.exitCode() + ": " + child.output());
  }

  private static String classPathWithTheCoreJar() {
    String coreJar = System.getProperty("warden.coreJar");
    return Arrays.stream(System.getProperty("java.class.path")
            .split(File.pathSeparator))
        .map(entry -> entry.endsWith("/warden-core/build/classes/java/main") ? coreJar : entry)
        .collect(Collectors.joining(File.pathSeparator));
  }

  private static List<String> between(List<String> classLoads, Class<?> first, Class<?> last) {
    int from = indexOf(classLoads, first.getName() + " ");
    int to = indexOf(classLoads, last.getName() + " ");
    if (from < 0 || to < from) {
      return List.of("no window between " + first.getName() + " and " + last.getName() + " source: file:" + System.getProperty(
          "warden.coreJar"));
    }
    return classLoads.subList(from + 1, to);
  }

  private static List<String> betweenTheMarkers(List<String> classLoads) {
    return between(classLoads, DescriptorLimitReached.class, DescriptorLimitLifted.class)
        .stream()
        .filter(line -> line.contains(" source: file:") && (line.contains("] dev.marcinromanowski.warden.") || line.endsWith("/")))
        .map(line -> line.substring(line.indexOf("] ") + 2))
        .toList();
  }

  private static int indexOf(List<String> classLoads, String className) {
    for (int at = 0; at < classLoads.size(); at++) {
      if (classLoads.get(at)
          .contains("] " + className)) {
        return at;
      }
    }
    return -1;
  }

  private static String java() {
    return Path.of(System.getProperty("java.home"), "bin", "java")
        .toString();
  }

  private static long number(String result, String key) {
    List<Long> numbers = Arrays.stream(result.split(" "))
        .filter(part -> part.startsWith(key + "="))
        .map(part -> Long.parseLong(part.substring(key.length() + 1)))
        .toList();
    assertThat(result)
        .contains(key + "=");
    return numbers.getFirst();
  }

  private BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host);
  }

  private SandboxLaunchRequest markedRequest(String name, String script) throws IOException {
    Path root = Files.createDirectories(scratch.resolve(name));
    return SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", script), 0,
        List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE)));
  }

  private Process holding(long pid) {
    int cpu = Runtime.getRuntime()
        .availableProcessors() - 1;
    try {
      DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/taskset", "-p", Long.toHexString(1L << cpu),
          String.valueOf(pid))));
      DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/chrt", "-i", "-p", "0", String.valueOf(pid))));
      return TestProcesses.start(List.of("/usr/bin/taskset", "-c", String.valueOf(cpu), "/bin/sh", "-c", "while :; do :; done # "
          + token));
    } catch (IOException | IllegalStateException refused) {
      return null;
    }
  }

  private static void stop(Process hog) {
    if (hog != null) {
      hog.destroyForcibly();
      awaitEnd(hog);
    }
  }

  private static void awaitEnd(Process process) {
    try {
      process.waitFor(PROBE_LIMIT.toSeconds(), TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitGone(long pid) {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (Files.exists(Path.of("/proc", String.valueOf(pid))) && System.nanoTime() - deadline < 0) {
      Thread.onSpinWait();
    }
  }

  private static boolean aliveWithNoKillPending(long pid) {
    try {
      List<String> status = Files.readAllLines(Path.of("/proc", String.valueOf(pid), "status"));
      boolean zombie = status.stream()
          .anyMatch(line -> line.startsWith("State:") && line.contains("Z"));
      long pending = mask(status, "SigPnd:") | mask(status, "ShdPnd:");
      return !zombie && (pending & SIGKILL_BIT) == 0;
    } catch (IOException gone) {
      return false;
    }
  }

  private static long mask(List<String> status, String field) {
    return status.stream()
        .filter(line -> line.startsWith(field))
        .map(line -> Long.parseUnsignedLong(line.substring(field.length())
            .strip(), 16))
        .findFirst()
        .orElse(0L);
  }

  private static boolean runsUnreaped(long pid) {
    try {
      String stat = Files.readString(Path.of("/proc", String.valueOf(pid), "stat"));
      char state = stat.charAt(stat.lastIndexOf(')') + 2);
      return state != 'Z' && state != 'X';
    } catch (NoSuchFileException gone) {
      return false;
    } catch (IOException unreadable) {
      return true;
    }
  }

  private static List<Long> inNamespace(Path namespace) throws IOException {
    List<Long> tasks = new ArrayList<>();
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.filter(entry -> entry.getFileName()
              .toString()
              .matches("[0-9]+"))
          .toList()) {
        try {
          if (Files.readSymbolicLink(entry.resolve("ns")
              .resolve("pid"))
              .equals(namespace)) {
            tasks.add(Long.parseLong(entry.getFileName()
                .toString()));
          }
        } catch (IOException gone) {
          continue;
        }
      }
    }
    return tasks;
  }
}
