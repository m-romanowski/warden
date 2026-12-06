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
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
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
  private static final int LOADER_GATE_EXIT = 71;
  private static final Duration WALK_LIMIT = Duration.ofSeconds(90);
  private static final int PAYLOAD_WAIT_STEPS = 2400;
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
  void siblingHoldingTheGateOfKilledLaunchersHeldStartRunsNoPayloadAndItsSandboxEndsOnceTheSiblingLetsGo() throws Exception {
    Path root = root("sibling");
    List<String> payload = LabelWriter.command(LabelWriter.compiledIn(root), root);
    HeldStart held = HeldStart.of(scratch, root, holder(), payload);
    boolean aliveWhileHeld;
    List<String> whileHeld;
    boolean ended;
    try (OutputStream sibling = Files.newOutputStream(BwrapSessionStore.SESSIONS_DIRECTORY.resolve(held.sessionId())
        .resolve("tools")
        .resolve(FifoLaunchGate.FILE_NAME), StandardOpenOption.WRITE)) {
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
  void bytesWrittenToTheOutersInputBeforeItsGateReleaseNothingAndReachThePayloadOnceTheGateLetsItGo() throws Exception {
    Path root = root("input-first");
    Path read = root.resolve("read");
    Path marker = root.resolve("ran");
    List<String> beforeTheByte = new ArrayList<>();
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.started(outer -> {
      try {
        OutputStream input = outer.getOutputStream();
        input.write("ab\n".getBytes(StandardCharsets.US_ASCII));
        input.flush();
      } catch (IOException refused) {
        throw new UncheckedIOException(refused);
      }
    })
        .gatedThrough(real -> WrittenGate.pausedBeforeTheByte(real, () -> {
          try {
            beforeTheByte.add("loader reading " + PayloadLoaderEnforcementTest.awaitTheLoaderReading(host[0].session())
                .isPresent());
          } catch (IOException unreadable) {
            throw new UncheckedIOException(unreadable);
          }
          SandboxedPayloadRows.pause(SETTLE);
          beforeTheByte.add("ran " + Files.exists(marker));
        }));
    Optional<Integer> exit;
    try (SandboxedProcess process = launcher(host[0])
        .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", "echo ran > \"$0\"; /bin/cat > \"$1\"", marker.toString(),
            read.toString())))) {
      host[0].outer()
          .getOutputStream()
          .close();
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    System.out.println("OBSERVED before the byte " + beforeTheByte + " exit " + exit);

    assertThat(beforeTheByte)
        .containsExactly("loader reading true", "ran false");
    assertThat(exit)
        .contains(0);
    assertThat(read)
        .hasContent("ab");
  }

  @Test
  void payloadHoldsNeitherTheGatesDescriptorNorTheEnvironmentsWhileItHoldsItsOwnStandardOnes() throws Exception {
    Path root = root("descriptors");
    Path held = root.resolve("held");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    Optional<Integer> exit;
    try (SandboxedProcess process = launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", "for fd in 0 1 2 3 4; do if [ -e /proc/self/fd/$fd ]; then"
            + " echo \"$fd held\"; else echo \"$fd free\"; fi; done > \"$0\"", held.toString())))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(exit)
        .contains(0);
    assertThat(held)
        .hasContent("0 held\n1 held\n2 held\n3 free\n4 free");
  }

  @Test
  void writerOfTheGateLeakedIntoTheOuterIsClosedBeforeTheGateOpensSoTheLoaderEndsOnaGateClosedWithoutTheByte() throws Exception {
    Path root = root("leaked-writer");
    Path marker = root.resolve("ran");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
        .startingThrough(argv -> {
          List<String> leaking = new ArrayList<>(List.of("/bin/sh", "-c", "exec 5> \"${0%/*}/" + FifoLaunchGate.FILE_NAME
              + "\"; exec \"$0\" \"$@\""));
          leaking.addAll(argv);
          return leaking;
        })
        .gatedThrough(WrittenGate::closedWithoutTheByte);
    boolean ended;
    Optional<Integer> exit;
    try (SandboxedProcess process = launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", "echo ran > \"$0\"", marker.toString())))) {
      ended = process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    System.out.println("OBSERVED ended " + ended + " exit " + exit + " log " + logOf(root));

    assertThat(ended)
        .isTrue();
    assertThat(exit)
        .contains(LOADER_GATE_EXIT);
    assertThat(refusedByTheLoader(root))
        .isTrue();
    assertThat(marker)
        .doesNotExist();
  }

  @Test
  void launchWhoseGateIsGoneBeforeTheStartIsRefusedNamingTheTrampolinesExitAndLeavesNothing() throws Exception {
    Path root = root("no-gate");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(session -> {
      try {
        Files.delete(session.toolsDirectory()
            .resolve(FifoLaunchGate.FILE_NAME));
      } catch (IOException refused) {
        throw new UncheckedIOException(refused);
      }
    });
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/true"))));
    System.out.println("OBSERVED " + refused);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("ended with exit 117. Warden's start of it reports that it could not open the session's gate");
    assertThat(logOf(root))
        .contains("warden sandbox start: the session's gate could not be opened (errno 2), so the sandbox is not started");
    assertThat(SessionEndLimitProbe.carriers(host.sessionId()))
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
    assertThat(profilesOf(host.sessionId()))
        .isEmpty();
  }

  @Test
  void gatesPathIsGoneOnceTheLaunchReturnedWhileItsPayloadRunsOnTheByte() throws Exception {
    Path root = root("unlinked");
    Path read = root.resolve("read");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    boolean named;
    Optional<Integer> exit;
    try (SandboxedProcess process = launcher(host)
        .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", "/bin/cat > \"$0\"", read.toString())))) {
      named = Files.exists(host.session()
          .toolsDirectory()
          .resolve(FifoLaunchGate.FILE_NAME), LinkOption.NOFOLLOW_LINKS);
      try (OutputStream input = host.outer()
          .getOutputStream()) {
        input.write("ab".getBytes(StandardCharsets.US_ASCII));
      }
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(named)
        .isFalse();
    assertThat(exit)
        .contains(0);
    assertThat(read)
        .hasContent("ab");
  }

  @Test
  void toolsDirectoriesAndGatesOfItsOwnAndOfAnotherLiveSessionAreUnreachableFromaSandboxWhoseStoreHoldsOnlyItsOwnBinds()
      throws Exception {
    Path root = root("unreached");
    Path reached = root.resolve("reached");
    Path ready = root.resolve("ready");
    Path done = root.resolve("done");
    HeldStart other = HeldStart.of(scratch, root("other"), holder(), List.of("/bin/true"));
    Path otherEntry = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(other.sessionId());
    Path otherGate = otherEntry.resolve("tools")
        .resolve(FifoLaunchGate.FILE_NAME);
    final Object otherGateKey = fileKey(otherGate);
    Path bridgeTools = Path.of(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY, "..", "tools");
    BwrapSession[] own = new BwrapSession[1];
    Object[] ownGateKey = new Object[1];
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(session -> {
      own[0] = session;
      List<Path> asked = List.of(root, BwrapSessionStore.SESSIONS_DIRECTORY, session.root(), session.toolsDirectory(),
          session.toolsDirectory()
              .resolve(FifoLaunchGate.FILE_NAME), bridgeTools, otherEntry, otherEntry.resolve("tools"), otherGate);
      try {
        ownGateKey[0] = fileKey(session.toolsDirectory()
            .resolve(FifoLaunchGate.FILE_NAME));
        Files.write(root.resolve("asked"), asked.stream()
            .map(Path::toString)
            .toList());
      } catch (IOException refused) {
        throw new UncheckedIOException(refused);
      }
    });
    Path plantedDirectory = Files.createDirectories(root.resolve("planted"));
    FifoLaunchGate.createIn(plantedDirectory)
        .close();
    final Object plantedKey = fileKey(plantedDirectory.resolve(FifoLaunchGate.FILE_NAME));
    String script = "while IFS= read -r p; do if [ -e \"$p\" ]; then echo \"reached $p\"; else echo \"absent $p\"; fi; done < asked"
        + " > \"$0\"; : > \"$1\"; i=0; while [ ! -e \"$2\" ] && [ $i -lt " + PAYLOAD_WAIT_STEPS + " ]; do /bin/sleep 0.05;"
        + " i=$((i + 1)); done; exit 0";
    Optional<Integer> exit;
    List<String> lines;
    Map<String, List<String>> seenByTheNamespace = new LinkedHashMap<>();
    NamespaceWalk walked;
    try {
      try (SandboxedProcess process = launcher(host)
          .launch(HeldStartProbe.request(root, List.of("/bin/sh", "-c", script, reached.toString(), ready.toString(),
              done.toString())))) {
        awaitFile(ready);
        Path namespaceRoot = Path.of("/proc", String.valueOf(processInTheNamespaceNaming(ready)), "root");
        for (Path directory : List.of(BwrapSessionStore.SESSIONS_DIRECTORY, own[0].root(), own[0].sessionDirectory())) {
          seenByTheNamespace.put(directory.toString(), listing(namespaceRoot, directory));
        }
        for (Path absent : List.of(own[0].toolsDirectory(), otherEntry)) {
          seenByTheNamespace.put(absent.toString(), List.of(String.valueOf(Files.exists(namespaceRoot.resolve(relative(absent)),
              LinkOption.NOFOLLOW_LINKS))));
        }
        walked = NamespaceWalk.over(namespaceRoot, List.of(plantedKey, otherGateKey, ownGateKey[0]), WALK_LIMIT);
        Files.createFile(done);
        process.waitFor(END_LIMIT);
        exit = process.exitCode();
      }
      lines = Files.readAllLines(reached);
    } finally {
      other.killTheLauncher();
      HeldStart.resume(other.outer());
      other.outerEndsWithin(END_LIMIT);
      other.endWhatIsLeft();
      swept(other.sessionId())
          .release();
    }
    final Path ownTools = own[0].toolsDirectory();
    System.out.println("OBSERVED " + lines + " namespace " + seenByTheNamespace + " walk visited " + walked.visited() + " in "
        + walked.took()
        .toMillis() + " ms, bounded " + walked.bounded() + ", found " + walked.found());

    assertThat(otherGateKey)
        .isNotNull();
    assertThat(ownGateKey[0])
        .isNotNull();
    assertThat(exit)
        .contains(0);
    assertThat(lines)
        .contains("reached " + root, "absent " + ownTools, "absent " + ownTools.resolve(FifoLaunchGate.FILE_NAME), "absent " + bridgeTools,
            "absent " + otherEntry, "absent " + otherEntry.resolve("tools"), "absent " + otherGate);
    assertThat(seenByTheNamespace)
        .containsExactly(Map.entry(BwrapSessionStore.SESSIONS_DIRECTORY.toString(), List.of(String.valueOf(own[0].root()
                .getFileName()))),
            Map.entry(own[0].root()
                .toString(), List.of("session")),
            Map.entry(own[0].sessionDirectory()
                .toString(), List.of(BwrapSessionPaths.PAYLOAD_SHELL_FILE_NAME, BwrapSessionPaths.TARGET_BINARY_FILE_NAME)),
            Map.entry(ownTools.toString(), List.of("false")),
            Map.entry(otherEntry.toString(), List.of("false")));
    assertThat(walked.bounded())
        .isFalse();
    assertThat(walked.found())
        .containsExactly(plantedKey);
  }

  private static Object fileKey(Path file) throws IOException {
    return Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
        .fileKey();
  }

  private static long processInTheNamespaceNaming(Path argument) throws IOException {
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        if (!name.matches("[0-9]+")) {
          continue;
        }
        String commandLine = readOrEmpty(entry.resolve("cmdline"));
        String status = readOrEmpty(entry.resolve("status"));
        boolean inside = status.lines()
            .anyMatch(line -> line.startsWith("NSpid:") && line.split("\t").length > 2);
        if (inside && commandLine.contains(argument.toString())) {
          return Long.parseLong(name);
        }
      }
    }
    throw new IllegalStateException("no process of the namespace names " + argument);
  }

  private static String readOrEmpty(Path file) {
    try {
      return Files.readString(file, StandardCharsets.ISO_8859_1);
    } catch (IOException gone) {
      return "";
    }
  }

  private static List<String> listing(Path namespaceRoot, Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(namespaceRoot.resolve(relative(directory)))) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  private static String relative(Path absolute) {
    return absolute.toString()
        .substring(1);
  }

  private static void awaitFile(Path file) {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (!Files.exists(file) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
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
    SeamedCaptureLaunchHost[] seamed = new SeamedCaptureLaunchHost[1];
    seamed[0] = SeamedCaptureLaunchHost.before(outer -> {
      PayloadGate.open(seamed[0].session());
      try {
        outer.waitFor();
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    })
        .startingThrough(HeldStart.through(HeldStart.delayer(scratch.resolve("delayer"))));
    SeamedCaptureLaunchHost host = seamed[0];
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
