package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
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
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongSupplier;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class ReleaseAfterArmedInitEnforcementTest {

  private static final int RUNS = 100;
  private static final int KILLED_RUNS = 20;
  private static final String MARKER = "ran";
  private static final Set<String> WAITING_ON_A_CHILD = Set.of("do_wait", "kernel_wait4");
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Duration LEFT_LIMIT = Duration.ofSeconds(3);
  private static final Duration BOUND = Duration.ofSeconds(1);
  private static final long POLL_NANOS = TimeUnit.MICROSECONDS.toNanos(100);
  private static final int SIGKILL = 9;
  private static final int SIGCONT = 18;
  private static final int SIGSTOP = 19;
  private static final FfmPidfdBinding PIDFDS = FfmPidfdBinding.link();

  private final String token = SandboxedPayloadRows.token();
  private int launches;

  @TempDir
  private Path scratch;

  @Test
  void initLeftWithoutItsOuterOnceItWaitsIsRefusedAndEndedThroughItsPidfdWhileTheSameLaunchUnkilledRunsItsPayload() throws Exception {
    Map<String, Integer> killed = new TreeMap<>();
    Map<String, Integer> unkilled = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < KILLED_RUNS; run++) {
      killed.merge(launchWithoutTheParentDeathSignal(true, wrong), 1, Integer::sum);
      unkilled.merge(launchWithoutTheParentDeathSignal(false, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED outer killed once the init waits " + killed + ", not killed " + unkilled);

    assertThat(wrong)
        .isEmpty();
    assertThat(killed)
        .containsOnlyKeys("refused, its parent gone, ended before the scan");
    assertThat(unkilled)
        .containsOnlyKeys("accepted, marker");
  }

  @Test
  void initStoppedAtTheCapturesFirstWchanReadIsNeverLetGoAndRunsNoPayloadThoughItsOuterDiesAtTheByte() throws Exception {
    Map<String, Integer> outcomes = new TreeMap<>();
    Map<String, Integer> atTheStop = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.merge(stoppedAtTheFirstWchanRead(atTheStop, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED init stopped at the capture's first wchan read " + outcomes + ", its wchan just before the stop "
        + atTheStop);

    assertThat(wrong)
        .isEmpty();
    assertThat(outcomes)
        .containsOnlyKeys("refused at the bound, no marker");
  }

  @Test
  void bwrapWhoseSetupFailsIsRefusedNamingItsExitOneWhileTheSameLaunchWithoutTheFailingBindRunsItsPayload() throws Exception {
    Map<String, Integer> failing = new TreeMap<>();
    Map<String, Integer> plain = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      failing.merge(setupOutcome(true, wrong), 1, Integer::sum);
      plain.merge(setupOutcome(false, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED failing setup " + failing + ", plain " + plain);

    assertThat(wrong)
        .isEmpty();
    assertThat(failing)
        .containsOnlyKeys("refused, exit 1, warden let no payload go");
    assertThat(plain)
        .containsOnlyKeys("accepted, exit 3, marker");
  }

  @Test
  void sandboxEndedAfterTheCaptureAndBeforeTheByteIsRefusedRunsNoPayloadAndLeavesNothingWhileTheSameLaunchUnendedRunsIt()
      throws Exception {
    Map<String, Integer> ended = new TreeMap<>();
    Map<String, Integer> unended = new TreeMap<>();
    List<String> wrong = new ArrayList<>();
    for (int run = 0; run < KILLED_RUNS; run++) {
      ended.merge(endedBeforeTheByte(true, wrong), 1, Integer::sum);
      unended.merge(endedBeforeTheByte(false, wrong), 1, Integer::sum);
    }
    System.out.println("OBSERVED sandbox ended before the byte " + ended + ", not ended " + unended);

    assertThat(wrong)
        .isEmpty();
    assertThat(ended)
        .containsOnlyKeys("refused at the byte, no marker");
    assertThat(unended)
        .containsOnlyKeys("accepted, marker");
  }

  @Test
  void launcherKilledRightAfterItLetThePayloadGoLeavesNoProcessAndItsSessionIsSwept() throws Exception {
    List<String> wrong = new ArrayList<>();
    int ranBeforeTheKill = 0;
    for (int run = 0; run < KILLED_RUNS; run++) {
      wrong.addAll(killedAfterTheRelease(token + run, false));
      List<String> control = killedAfterTheRelease(token + "9" + run, true);
      if (control.isEmpty()) {
        ranBeforeTheKill++;
      }
      wrong.addAll(control);
    }
    System.out.println("OBSERVED payload seen running before the kill in " + ranBeforeTheKill + " of " + KILLED_RUNS);

    assertThat(wrong)
        .isEmpty();
    assertThat(ranBeforeTheKill)
        .isEqualTo(KILLED_RUNS);
  }

  private String launchWithoutTheParentDeathSignal(boolean killed, List<String> wrong) throws IOException {
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    AtomicBoolean done = new AtomicBoolean(!killed);
    long[] init = {-1};
    String[] atTheScan = {"no scan"};
    host[0] = SeamedCaptureLaunchHost.startedScanning(_ -> {}, real -> sessionId -> {
      if (init[0] > 0 && atTheScan[0].equals("no scan")) {
        atTheScan[0] = endsWithin(init[0], Duration.ofSeconds(1)) ? "ended before the scan" : "alive at the scan";
      }
      return real.scan(sessionId);
    })
        .startingThrough(FastExitKernelEnforcementTest::withoutTheParentDeathSignal)
        .readingThrough(real -> file -> {
          String content = real.read(file);
          if (file.endsWith("wchan") && WAITING_ON_A_CHILD.contains(content.strip()) && done.compareAndSet(false, true)) {
            init[0] = pidOf(file);
            if (!signalled(firstChild(init[0]), SIGSTOP)) {
              wrong.add("the command process of init " + init[0] + " could not be stopped");
            }
            Process outer = host[0].outer();
            outer.destroyForcibly();
            awaitEnd(outer);
          }
          return content;
        });
    SandboxLaunchRequest request = markedRequest("echo ran > " + MARKER);
    String outcome;
    try (SandboxedProcess process = launcher(host[0])
        .launch(request)) {
      process.waitFor(END_LIMIT);
      outcome = Files.exists(request.sandboxRoot()
          .resolve(MARKER)) ? "accepted, marker" : "accepted, no marker";
    } catch (SandboxEstablishmentException refused) {
      outcome = (refused.getMessage()
          .contains("no longer has bwrap pid " + host[0].outer()
              .pid() + " as its parent") ? "refused, its parent gone" : "refused: " + refused.getMessage()) + ", " + atTheScan[0];
      if (Files.exists(request.sandboxRoot()
          .resolve(MARKER))) {
        wrong.add("refused with a marker: " + refused.getMessage());
      }
    }
    left(host[0], wrong);
    return outcome;
  }

  private String stoppedAtTheFirstWchanRead(Map<String, Integer> atTheStop, List<String> wrong) throws IOException {
    AtomicBoolean seamed = new AtomicBoolean();
    long[] stopped = {-1, -1};
    int[] descriptors = {-1, -1};
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.started(_ -> {})
        .readingThrough(real -> file -> {
          if (file.endsWith("wchan") && seamed.compareAndSet(false, true)) {
            stopped[0] = pidOf(file);
            stopped[1] = until(() -> firstChild(stopped[0]));
            descriptors[0] = (int) PIDFDS.open(stopped[0]);
            descriptors[1] = stopped[1] > 0 ? (int) PIDFDS.open(stopped[1]) : -1;
            atTheStop.merge(wchanOf(stopped[0]), 1, Integer::sum);
            if (!sent(descriptors[0], SIGSTOP) || !sent(descriptors[1], SIGSTOP) || until(() -> stoppedState(stopped[0])) < 0) {
              wrong.add("init " + stopped[0] + " or its command process " + stopped[1] + " could not be stopped");
            }
          }
          return real.read(file);
        })
        .gatedThrough(real -> new WrittenGate(real, () -> {
          Process outer = host[0].outer();
          outer.destroyForcibly();
          awaitEnd(outer);
          sent(descriptors[0], SIGCONT);
          sent(descriptors[1], SIGCONT);
        }));
    SandboxLaunchRequest request = boundedRequest("echo ran > " + MARKER);
    Path marker = request.sandboxRoot()
        .resolve(MARKER);
    String outcome;
    try (SandboxedProcess process = launcher(host[0])
        .launch(request)) {
      process.waitFor(END_LIMIT);
      outcome = "accepted";
    } catch (SandboxEstablishmentException refused) {
      outcome = refused.getMessage()
          .contains("did not wait on bwrap's command process") ? "refused at the bound" : "refused: " + refused.getMessage();
    }
    SandboxedPayloadRows.pause(Duration.ofMillis(200));
    outcome += Files.exists(marker) ? ", marker" : ", no marker";
    if (!seamed.get()) {
      outcome = "no wchan read, " + outcome;
    }
    sent(descriptors[0], SIGKILL);
    for (int descriptor : descriptors) {
      if (descriptor >= 0) {
        PIDFDS.close(descriptor);
      }
    }
    left(host[0], wrong);
    return outcome;
  }

  private static boolean sent(int descriptor, int signal) {
    return descriptor >= 0 && PIDFDS.sendSignal(descriptor, signal) == 0;
  }

  private static String wchanOf(long pid) {
    try {
      return Files.readString(Path.of("/proc", String.valueOf(pid), "wchan"))
          .strip();
    } catch (IOException gone) {
      return "unreadable";
    }
  }

  private String setupOutcome(boolean failingBind, List<String> wrong) throws IOException {
    UnaryOperator<List<String>> argv = failingBind ? given -> {
      List<String> failing = new ArrayList<>(given);
      failing.addAll(1, List.of("--ro-bind", scratch.resolve("absent-" + token)
          .toString(), "/absent"));
      return failing;
    } : UnaryOperator.identity();
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
        .startingThrough(argv);
    SandboxLaunchRequest request = markedRequest("echo ran > " + MARKER + "; exit 3");
    String outcome;
    try (SandboxedProcess process = launcher(host)
        .launch(request)) {
      boolean ended = process.waitFor(END_LIMIT);
      outcome = "accepted, exit " + (ended ? process.exitCode()
          .map(String::valueOf)
          .orElse("none") : "none") + (Files.exists(request.sandboxRoot()
          .resolve(MARKER)) ? ", marker" : ", no marker");
    } catch (SandboxEstablishmentException refused) {
      boolean named = refused.getMessage()
          .contains("ended with exit 1") && refused.getMessage()
          .contains("so warden let no payload go");
      outcome = named ? "refused, exit 1, warden let no payload go" : "refused: " + refused.getMessage();
    }
    left(host, wrong);
    return outcome;
  }

  private String endedBeforeTheByte(boolean ended, List<String> wrong) throws IOException {
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.after(outer -> {
      if (ended) {
        outer.destroyForcibly();
        awaitEnd(outer);
        awaitGone(host[0].initPid());
      }
    });
    SandboxLaunchRequest request = markedRequest("echo ran > " + MARKER);
    Path marker = request.sandboxRoot()
        .resolve(MARKER);
    String outcome;
    try (SandboxedProcess process = launcher(host[0])
        .launch(request)) {
      process.waitFor(END_LIMIT);
      outcome = Files.exists(marker) ? "accepted, marker" : "accepted, no marker";
    } catch (SandboxEstablishmentException refused) {
      String message = refused.getMessage();
      boolean atTheByte = message.startsWith("writing the byte that lets the payload go to the gate of bwrap pid " + host[0].outer()
          .pid() + " failed") && message.endsWith("so warden let no payload go");
      outcome = (atTheByte ? "refused at the byte" : "refused: " + message) + (Files.exists(marker) ? ", marker" : ", no marker");
    }
    left(host[0], wrong);
    return outcome;
  }

  private List<String> killedAfterTheRelease(String sleeper, boolean afterItRuns) throws IOException, InterruptedException {
    List<String> wrong = new ArrayList<>();
    Path probeScratch = Files.createDirectories(scratch.resolve("probe-" + launches++));
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), ReleasedLaunchProbe.class
        .getName(), probeScratch.toString(), sleeper);
    Process probe = TestProcesses.start(command);
    Optional<String> session = Optional.empty();
    BufferedReader lines = new BufferedReader(new InputStreamReader(probe.getInputStream(), StandardCharsets.UTF_8));
    for (String line = lines.readLine(); line != null; line = lines.readLine()) {
      if (line.startsWith(ReleasedLaunchProbe.RELEASED)) {
        session = Optional.of(line.substring(ReleasedLaunchProbe.RELEASED.length()));
        break;
      }
    }
    if (afterItRuns && !seenRunning(sleeper)) {
      wrong.add("the payload of " + sleeper + " was never seen running");
    }
    probe.destroyForcibly();
    probe.waitFor(END_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    if (session.isEmpty()) {
      wrong.add("the probe for " + sleeper + " never let its payload go");
      return wrong;
    }
    List<String> left = SandboxedPayloadRows.carryingAfter(sleeper, LEFT_LIMIT);
    if (!left.isEmpty()) {
      wrong.add("killed launcher of " + sleeper + " left " + left);
    }
    BwrapSessionStore.sweep(_ -> {}, TestHostTools.SUDO);
    if (LinuxSessionState.sessionEntries()
        .contains(session.get())) {
      wrong.add("session " + session.get() + " of " + sleeper + " was not swept");
    }
    return wrong;
  }

  private static boolean seenRunning(String sleeper) throws IOException {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      if (!SandboxedPayloadRows.carrying(sleeper)
          .isEmpty()) {
        return true;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
    return false;
  }

  private void left(SeamedCaptureLaunchHost host, List<String> wrong) throws IOException {
    if (host.session() != null && SessionEndLimitProbe.carriers(host.sessionId()) != SandboxEndScanKind.EMPTY) {
      wrong.add("session " + host.sessionId() + " left a carrier");
    }
  }

  private SandboxLaunchRequest markedRequest(String script) throws IOException {
    String name = "armed-" + launches++;
    Path root = Files.createDirectories(scratch.resolve(name));
    return SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", script), 0,
        List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE)));
  }

  private static BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host);
  }

  private static long pidOf(Path procFile) {
    return Long.parseLong(procFile.getParent()
        .getFileName()
        .toString());
  }

  private static long firstChild(long pid) {
    try {
      String children = Files.readString(Path.of("/proc", String.valueOf(pid), "task", String.valueOf(pid), "children"))
          .strip();
      return children.isEmpty() ? -1 : Long.parseLong(children.split(" ")[0]);
    } catch (IOException gone) {
      return -1;
    }
  }

  private static long until(LongSupplier found) {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      long value = found.getAsLong();
      if (value > 0) {
        return value;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return -1;
  }

  private static boolean signalled(long pid, int signal) {
    if (pid <= 0) {
      return false;
    }
    long descriptor = PIDFDS.open(pid);
    if (descriptor < 0) {
      return false;
    }
    try {
      return PIDFDS.sendSignal((int) descriptor, signal) == 0;
    } finally {
      PIDFDS.close((int) descriptor);
    }
  }

  private static long stoppedState(long pid) {
    try {
      String stat = Files.readString(Path.of("/proc", String.valueOf(pid), "stat"));
      return Character.toUpperCase(stat.charAt(stat.lastIndexOf(')') + 2)) == 'T' ? 1 : -1;
    } catch (IOException gone) {
      return -1;
    }
  }

  private static boolean endsWithin(long pid, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    while (System.nanoTime() - deadline < 0) {
      try {
        String stat = Files.readString(Path.of("/proc", String.valueOf(pid), "stat"));
        char state = stat.charAt(stat.lastIndexOf(')') + 2);
        if (state == 'Z' || state == 'X') {
          return true;
        }
      } catch (IOException gone) {
        return true;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return false;
  }

  private SandboxLaunchRequest boundedRequest(String script) throws IOException {
    String name = "armed-" + launches++;
    Path root = Files.createDirectories(scratch.resolve(name));
    return SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve(name + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE))
        .timeouts(SandboxTimeouts.defaults()
            .withPayloadStart(BOUND))
        .build();
  }

  private static void awaitGone(long pid) {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (Files.exists(Path.of("/proc", String.valueOf(pid))) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(1));
    }
  }

  private static void awaitEnd(Process process) {
    try {
      process.waitFor(END_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
