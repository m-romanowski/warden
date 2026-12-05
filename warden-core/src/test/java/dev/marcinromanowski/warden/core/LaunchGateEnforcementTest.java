package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class LaunchGateEnforcementTest {

  private static final int HELD_RUNS = 20;
  private static final int INTERRUPTED_RUNS = 5;
  private static final Duration RUNS_LIMIT = Duration.ofSeconds(5);
  private static final Duration END_LIMIT = Duration.ofSeconds(15);
  private static final Duration SETTLE = Duration.ofSeconds(1);
  private static final Duration SIBLING_HOLDS = Duration.ofSeconds(3);
  private static final Duration NEVER_LABELLED_MARGIN = Duration.ofMillis(1500);
  private static final double INTERRUPTED_CPU_TIMES = 2.5;
  private static final int MACHINE_OFFSET = 18;
  private static final String NEVER_LABELLED_SECONDS = "30";
  private static final Duration NEVER_LABELLED_BOUND = Duration.ofSeconds(10);
  private static final String LOADER_REFUSED = "the launcher ended or refused before it let the payload go";
  private static final Path POLICY_PROFILES = Path.of("/sys/kernel/security/apparmor/policy/profiles");

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @Test
  void launcherKilledWhileItsStartIsHeldRunsNoPayloadThroughTheUnloadOfItsPolicy() throws Exception {
    List<String> ran = new ArrayList<>();
    List<Integer> unrefused = new ArrayList<>();
    for (int run = 0; run < HELD_RUNS; run++) {
      Path root = root("unloaded-" + run);
      List<String> payload = LabelWriter.command(LabelWriter.compiledIn(root), root);
      HeldStart held = HeldStart.of(scratch, root, holder(), payload);
      held.killTheLauncher();
      BwrapSession swept = swept(held.sessionId());
      List<String> atTheUnload = new ArrayList<>();
      BwrapSession seamed = new BwrapSession(swept.root(), swept.lock(), swept.timeouts(), () -> {
        resumeUntilThePayloadRunsOrTheOuterEnded(held);
        atTheUnload.addAll(labels(root));
        return swept.unload()
            .get();
      }, swept.scan(), swept.diagnostics());
      Optional<String> kept = seamed.release();
      List<String> labels;
      List<Long> left;
      try {
        SandboxedPayloadRows.pause(SETTLE);
        labels = labels(root);
        left = held.left();
      } finally {
        held.endWhatIsLeft();
        if (kept.isPresent()) {
          held.outerEndsWithin(END_LIMIT);
          swept(held.sessionId())
              .release();
        }
      }
      System.out.println("OBSERVED kept " + kept + " at the unload " + distinct(atTheUnload) + " labels " + labels.size() + " "
          + distinct(labels) + " left " + left.size() + " log " + logOf(root));
      if (!labels.isEmpty()) {
        ran.add("run " + run + " wrote " + distinct(labels));
      }
      if (!refusedByTheLoader(root)) {
        unrefused.add(run);
      }
    }

    assertThat(ran)
        .isEmpty();
    assertThat(unrefused)
        .isEmpty();
  }

  @Test
  void launcherKilledWhileItsStartIsHeldRunsNoPayloadAndItsSandboxEnds() throws Exception {
    Path root = root("no-sibling");
    List<String> payload = LabelWriter.command(LabelWriter.compiledIn(root), root);
    HeldStart held = HeldStart.of(scratch, root, holder(), payload);
    held.killTheLauncher();
    HeldStart.resume(held.outer());
    final boolean ended = held.outerEndsWithin(END_LIMIT);
    List<String> labels = labels(root);
    held.endWhatIsLeft();
    held.outerEndsWithin(END_LIMIT);
    Optional<String> kept = swept(held.sessionId())
        .release();
    System.out.println("OBSERVED ended " + ended + " labels " + labels.size() + " " + distinct(labels) + " kept " + kept + " log "
        + logOf(root));

    assertThat(refusedByTheLoader(root))
        .isTrue();
    assertThat(labels)
        .isEmpty();
    assertThat(ended)
        .isTrue();
    assertThat(kept)
        .isEmpty();
  }

  @Test
  void siblingHoldingTheInputOfKilledLaunchersHeldStartRunsNoPayloadAndItsSandboxEndsOnceTheSiblingLetsGo() throws Exception {
    Path root = root("sibling");
    List<String> payload = LabelWriter.command(LabelWriter.compiledIn(root), root);
    HeldStart held = HeldStart.of(scratch, root, holder(), payload);
    boolean aliveWhileHeld;
    List<String> whileHeld;
    boolean ended;
    try (OutputStream sibling = Files.newOutputStream(Path.of("/proc", String.valueOf(held.outer()), "fd", "0"))) {
      held.killTheLauncher();
      HeldStart.resume(held.outer());
      SandboxedPayloadRows.pause(SIBLING_HOLDS);
      aliveWhileHeld = HeldStart.runs(held.outer());
      whileHeld = labels(root);
    } finally {
      ended = held.outerEndsWithin(END_LIMIT);
    }
    List<String> after = labels(root);
    held.endWhatIsLeft();
    held.outerEndsWithin(END_LIMIT);
    Optional<String> kept = swept(held.sessionId())
        .release();
    System.out.println("OBSERVED alive while held " + aliveWhileHeld + " labels " + whileHeld.size() + " then ended " + ended + " labels "
        + after.size() + " kept " + kept + " log " + logOf(root));

    assertThat(whileHeld)
        .isEmpty();
    assertThat(after)
        .isEmpty();
    assertThat(aliveWhileHeld)
        .isTrue();
    assertThat(ended)
        .isTrue();
    assertThat(kept)
        .isEmpty();
  }

  @Test
  void heldStartOfLiveLauncherRunsItsPayloadUnderTheSessionsFullStackOnceResumed() throws Exception {
    Path root = root("resumed");
    List<String> payload = LabelWriter.command(LabelWriter.compiledIn(root), root);
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(outer -> {
      HeldStart.awaitStopped(outer.pid());
      try {
        HeldStart.resume(outer.pid());
      } catch (IOException refused) {
        throw new UncheckedIOException(refused);
      }
    })
        .startingThrough(HeldStart.through(holder()));
    try (SandboxedProcess process = launcher(host)
        .launch(HeldStartProbe.request(root, payload))) {
      awaitLabels(root);
      process.destroyForcibly();
    }
    List<String> labels = distinct(labels(root));
    System.out.println("OBSERVED labels " + labels);

    assertThat(labels)
        .singleElement()
        .asString()
        .startsWith(AppArmorSessionProfileNames.of(host.sessionId())
            .stackedLabel());
  }

  @Test
  void payloadReadsExactlyTheBytesWrittenToItsInputRightAfterTheLaunchReturned() throws Exception {
    Path root = root("first-bytes");
    Path read = root.resolve("read");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(BridgePlumbingPathEnforcementTest::delayTheEgressListener);
    Optional<Integer> exit;
    try (SandboxedProcess process = launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", "/bin/cat > \"$0\"", read.toString())))) {
      try (OutputStream input = host.outer()
          .getOutputStream()) {
        input.write("ab".getBytes(StandardCharsets.US_ASCII));
      }
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(exit)
        .contains(0);
    assertThat(read)
        .hasContent("ab");
  }

  @Test
  void outerThatNeverCarriesTheSessionsLabelIsRefusedWithinTheCapturesBoundAndEnds() throws Exception {
    Path root = root("never-labelled");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
        .startingThrough(_ -> List.of("/bin/sleep", NEVER_LABELLED_SECONDS));
    long began = System.nanoTime();
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/true"), SandboxTimeouts.defaults()
            .withPayloadStart(NEVER_LABELLED_BOUND))));
    Duration took = Duration.ofNanos(System.nanoTime() - began);
    System.out.println("OBSERVED took " + took.toMillis() + " ms " + refused.getMessage());

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(took)
        .isBetween(NEVER_LABELLED_BOUND, NEVER_LABELLED_BOUND.plus(NEVER_LABELLED_MARGIN));
    assertThat(host.outer()
        .isAlive())
        .isFalse();
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
  }

  @Test
  void interruptedLaunchOfAnOuterThatNeverCarriesTheLabelSpendsTheCpuOfAnUninterruptedOneAndKeepsTheFlag() throws Exception {
    List<Double> ratios = new ArrayList<>();
    List<Boolean> kept = new ArrayList<>();
    for (int run = 0; run < INTERRUPTED_RUNS; run++) {
      long plain = cpuOfNeverLabelledLaunch("plain-" + run, false);
      kept.add(Thread.interrupted());
      long interrupted = cpuOfNeverLabelledLaunch("interrupted-" + run, true);
      kept.add(Thread.interrupted());
      ratios.add((double) interrupted / plain);
      System.out.println("OBSERVED cpu ms plain " + Duration.ofNanos(plain)
          .toMillis() + " interrupted " + Duration.ofNanos(interrupted)
          .toMillis());
    }

    assertThat(kept)
        .containsExactly(false, true, false, true, false, true, false, true, false, true);
    assertThat(ratios)
        .allSatisfy(ratio -> assertThat(ratio)
            .isLessThanOrEqualTo(INTERRUPTED_CPU_TIMES));
  }

  @Test
  void outerThatCarriesTheLabelOnlyAfterFiftyMillisecondsAndEndedBeforeTheCaptureIsRefusedAndLeavesNothing() throws Exception {
    Path root = root("delayed");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.before(outer -> {
      PayloadGate.open(outer);
      try {
        outer.waitFor();
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    })
        .startingThrough(HeldStart.through(HeldStart.delayer(scratch.resolve("delayer"))));
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", "exit 3"))));
    System.out.println("OBSERVED " + refused);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("ended before")
        .hasMessageContaining("ended with exit 3");
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
  }

  @Test
  void bwrapOfAnotherMachineIsRefusedBeforeAnyProcessStarts() throws Exception {
    Path root = root("foreign");
    LinuxHostTools installed = TestHostTools.linux();
    byte[] foreign = Files.readAllBytes(installed.bwrap());
    foreign[MACHINE_OFFSET] ^= 1;
    Path bwrap = Files.write(root.resolveSibling("foreign-bwrap"), foreign);
    Files.setPosixFilePermissions(bwrap, PosixFilePermissions.fromString("rwxr-xr-x"));
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    LinuxHostTools resolving = LinuxHostTools.builder()
        .sudo(installed.sudo())
        .bwrap(bwrap)
        .socat(installed.socat())
        .sleep(installed.sleep())
        .shell(installed.shell())
        .copied("bwrap", PayloadLoader.sha256(foreign))
        .build();
    Throwable refused = catchThrowable(() -> new BwrapSandboxedProcessLauncher(resolving, _ -> {}, host)
        .launch(HeldStartProbe.request(root, List.of("/bin/true"))));
    System.out.println("OBSERVED " + refused);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("so this kernel may not run the loader");
    assertThat(host.outer())
        .isNull();
  }

  @Test
  void launchWhoseSessionBwrapIsGoneBeforeTheStartIsRefusedAndLeavesNothing() throws Exception {
    Path root = root("no-bwrap");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(session -> {
      try {
        Files.delete(session.toolsDirectory()
            .resolve("bwrap"));
      } catch (IOException refused) {
        throw new UncheckedIOException(refused);
      }
    });
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/true"))));
    System.out.println("OBSERVED " + refused);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("it could not start the session's bwrap (errno 2)");
    assertThat(SessionEndLimitProbe.carriers(host.sessionId()))
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
    assertThat(profilesOf(host.sessionId()))
        .isEmpty();
  }

  @Test
  void failedLaunchWhoseHeldOuterWasNotKilledAtTheDescriptorLimitKeepsItsSessionAndItsProfiles() throws Exception {
    Path root = root("not-killed");
    String holder = holder()
        .toString();
    List<String> command = List.of(java(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionEndLimitProbe.class.getName(), "outerNotKilled", scratch.toString(), root.toString(), holder);
    SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command), Duration.ofSeconds(120), command);
    System.out.println("OBSERVED " + child.output());

    assertThat(child.output()
        .lines()
        .filter(line -> line.startsWith("run "))
        .toList())
        .containsExactly("run emfile=true scan=EMPTY outerAlive=true session=true profiles=3 afterTheOuterEnded=swept");
  }

  private long cpuOfNeverLabelledLaunch(String name, boolean interrupted) throws IOException {
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    long[] began = new long[1];
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      began[0] = threads.getCurrentThreadCpuTime();
    })
        .startingThrough(_ -> List.of("/bin/sleep", NEVER_LABELLED_SECONDS));
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(HeldStartProbe.request(root(name), List.of("/bin/true"), SandboxTimeouts.defaults()
            .withPayloadStart(NEVER_LABELLED_BOUND))));
    final long spent = threads.getCurrentThreadCpuTime() - began[0];

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class);
    return spent;
  }

  private void resumeUntilThePayloadRunsOrTheOuterEnded(HeldStart held) {
    try {
      HeldStart.resume(held.outer());
      long deadline = System.nanoTime() + RUNS_LIMIT.toNanos();
      while (System.nanoTime() - deadline < 0 && HeldStart.runs(held.outer()) && labels(held.root())
          .isEmpty()) {
        SandboxedPayloadRows.pause(Duration.ofMillis(2));
      }
    } catch (IOException refused) {
      throw new UncheckedIOException(refused);
    }
  }

  private static BwrapSession swept(String sessionId) throws IOException {
    Path root = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(sessionId);
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    return new BwrapSession(root, lock, SandboxTimeouts.defaults(), _ -> {}, TestHostTools.SUDO);
  }

  private static void awaitLabels(Path root) {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (labels(root)
        .isEmpty() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
  }

  private static List<String> labels(Path root) {
    try {
      return LabelWriter.read(root);
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static List<String> distinct(List<String> labels) {
    return labels.stream()
        .distinct()
        .toList();
  }

  private static boolean refusedByTheLoader(Path root) throws IOException {
    return String.join("\n", logOf(root))
        .contains(LOADER_REFUSED);
  }

  private static List<String> logOf(Path root) throws IOException {
    Path log = root.resolveSibling(root.getFileName() + ".log");
    return Files.exists(log) ? Files.readAllLines(log) : List.of();
  }

  private static List<String> profilesOf(String sessionId) throws IOException {
    return LinuxSessionState.wardenProfiles(POLICY_PROFILES)
        .stream()
        .filter(profile -> profile.contains(sessionId))
        .toList();
  }

  private static BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host);
  }

  private Path holder() throws IOException {
    return HeldStart.holder(scratch.resolve("holder"));
  }

  private static String java() {
    return Path.of(System.getProperty("java.home"), "bin", "java")
        .toString();
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
