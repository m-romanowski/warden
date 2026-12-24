package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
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
class PolicyHelperDecisionEnforcementTest {

  private static final List<String> HOST = List.of();
  private static final Duration SETTLE = Duration.ofMillis(300);
  private static final Duration APPEAR_LIMIT = Duration.ofSeconds(20);
  private static final Duration LOCK_LIMIT = Duration.ofSeconds(20);
  private static final String SCAN_START = "  my ($tasks, $errors, $canary_seen, @found) = (0, 0, 0);";
  private static final String PAUSED_SCAN = "  Time::HiRes::sleep(30);\n" + SCAN_START;
  private static final String NO_UNIT = "#!/bin/sh\nexit 1\n";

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
  void helperKilledDuringItsScanFreesTheLockAtOnceWhileItsCanaryLives() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .seam("    syscall($prctl, $PR_SET_PDEATHSIG, 9, 0, 0, 0) == 0 or POSIX::_exit(1);\n", "")
        .seam(SCAN_START, PAUSED_SCAN)
        .build()) {
      helper.list(id);
      StartedHelperRun run = helper.start(HOST, "", "unload", id);
      long canary = awaitProcess(id, false);
      long decider = awaitProcess(id, true);

      root("/bin/kill", "-KILL", String.valueOf(decider));
      run.finished(APPEAR_LIMIT);
      boolean free = lockFree(helper.lock(id));
      boolean canaryAlive = ProcessHandle.of(canary)
          .map(ProcessHandle::isAlive)
          .orElse(false);
      ProcessHandle.of(canary)
          .ifPresent(ProcessHandle::destroyForcibly);

      assertThat(canaryAlive)
          .isTrue();
      assertThat(free)
          .isTrue();
    }
  }

  @Test
  void verdictTheUnitPrintsAfterTheCallersKillIsNeverTaken() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .systemdRun("#!/bin/sh\nfor a; do ms=$a; done\n"
            + "( /bin/sleep $(( (ms + 500 + 999) / 1000 )); /usr/bin/sed -i '/-" + id + " /d' '"
            + GeneratedPolicyHelper.PROFILES_PLACEHOLDER + "'; echo 'warden-unload-verdict: 0' ) &\nwait\n")
        .build()) {
      helper.list(id);

      HelperRun run = helper.run(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, "", "unload", id, "4000");

      assertThat(run.exit())
          .isEqualTo(77);
      assertThat(run.decider())
          .isIn("D3", "last");
    }
  }

  @Test
  void unitAnsweringZeroWhileaNameIsStillListedFallsThroughAndNeverAnswersZero() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .systemdRun("#!/bin/sh\necho 'warden-unload-verdict: 0'\n")
        .build()) {
      helper.list(id);

      HelperRun run = helper.run(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, "", "unload", id, "5000");

      assertThat(run.exit())
          .isEqualTo(77);
      assertThat(run.decider())
          .isEqualTo("last");
      assertThat(helper.listed(id))
          .isTrue();
    }
  }

  @Test
  void kernelWithoutTheNamespaceIdIoctlIsReadByTheInodeAndDecidesInTheInitialNamespace() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .seam("my $NS_GET_ID = 0x8008b70d;", "my $NS_GET_ID = 0x8008b7ff;")
        .systemdRun(NO_UNIT)
        .build()) {
      helper.list(id);

      HelperRun run = helper.run(HOST, "", "unload", id);

      assertThat(run.exit())
          .isZero();
      assertThat(run.decider())
          .isEqualTo("D1");
      assertThat(helper.listed(id))
          .isFalse();
    }
  }

  @Test
  void deadlineAboveTheRangeIsReadAsItsMaximumAndOneBelowAsItsMinimum() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    Path recorded = scratch.resolve("unit-arguments");
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .systemdRun("#!/bin/sh\numask 022\necho \"$*\" > '" + recorded + "'\nexit 1\n")
        .build()) {
      helper.list(id);
      HelperRun above = helper.run(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, "", "unload", id, "999999999");
      StartedHelperRun holder = HelperRun.start(helper.root(), List.of("/usr/bin/sudo", "-n", "/usr/bin/flock", helper.lock(id)
          .toString(), "/bin/sleep", "4"), "");
      HeldLocks.awaitHeld(helper.lock(id), LOCK_LIMIT, holder);

      final HelperRun below = helper.run(HOST, "", "unload", id, "5");
      holder.finished(APPEAR_LIMIT);

      assertThat(above.exit())
          .isEqualTo(77);
      assertThat(Files.readString(recorded))
          .containsAnyOf("RuntimeMaxSec=598 ", "RuntimeMaxSec=599 ");
      assertThat(below.exit())
          .isEqualTo(77);
      assertThat(below.decider())
          .isEqualTo("lock-timeout");
      assertThat(below.elapsed())
          .isGreaterThanOrEqualTo(Duration.ofMillis(900))
          .isLessThan(Duration.ofMillis(2500));
    }
  }

  @Test
  void workDirectoryIsRemovedOnaNormalEndAndOnTermHupAndPipeInEitherPhaseAndLeftBySigkill() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .seam(SCAN_START, PAUSED_SCAN)
        .build()) {
      HelperRun normal = helper.run(HOST, "", "unload", id);
      final List<Path> afterNormal = helper.workDirectories();
      final List<Path> afterTerm = endedBy(helper, id, "-TERM");
      final List<Path> afterHup = endedBy(helper, id, "-HUP");
      final List<Path> afterPipe = endedBy(helper, id, "-PIPE");
      final List<Path> afterKill = endedBy(helper, id, "-KILL");
      List<String> inTheShellPhase = new ArrayList<>();
      for (String signal : List.of("-HUP", "-PIPE", "-TERM")) {
        inTheShellPhase.add(signal + " " + shellPhaseEndedBy(helper, id, signal));
      }

      assertThat(normal.decider())
          .isEqualTo("step0");
      assertThat(inTheShellPhase)
          .containsExactly("-HUP exit=129 work-directory=removed", "-PIPE exit=141 work-directory=removed",
              "-TERM exit=143 work-directory=removed");
      assertThat(afterNormal)
          .isEmpty();
      assertThat(afterTerm)
          .isEmpty();
      assertThat(afterHup)
          .isEmpty();
      assertThat(afterPipe)
          .isEmpty();
      assertThat(afterKill)
          .hasSize(1);
    }
  }

  @Test
  void originIsAbsentWhileTheParserLoadsAndPresentOnceTheLoadSucceeded() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .handingOffParser(Duration.ofSeconds(2))
        .build()) {
      StartedHelperRun load = helper.start(HOST, HelperBodies.READING_EVERYTHING, "load", id);
      HeldLocks.awaitHeld(helper.lock(id), LOCK_LIMIT, load);
      boolean duringTheParse = Files.exists(helper.origin(id));
      HelperRun loaded = load.finished(APPEAR_LIMIT);
      boolean afterTheLoad = Files.exists(helper.origin(id));
      HelperRun unloaded = helper.run(HOST, "", "unload", id);

      assertThat(duringTheParse)
          .isFalse();
      assertThat(loaded.exit())
          .isZero();
      assertThat(afterTheLoad)
          .isTrue();
      assertThat(unloaded.exit())
          .isZero();
    } finally {
      LeftSessions.unloadIfLoaded(id);
    }
  }

  @Test
  void unloadWhileaLoadHoldsTheLockTimesOutAtItsDeadlineAndaLongerOneDecidesAfterTheLoad() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .handingOffParser(Duration.ofSeconds(3))
        .build()) {
      StartedHelperRun load = helper.start(HOST, HelperBodies.READING_EVERYTHING, "load", id);
      HeldLocks.awaitHeld(helper.lock(id), LOCK_LIMIT, load);
      HelperRun timedOut = helper.run(HOST, "", "unload", id, "1000");
      StartedHelperRun longer = helper.start(HOST, "", "unload", id, "10000");
      HelperRun loaded = load.finished(APPEAR_LIMIT);
      HelperRun decided = longer.finished(APPEAR_LIMIT);

      assertThat(loaded.exit())
          .isZero();
      assertThat(timedOut.exit())
          .isEqualTo(77);
      assertThat(timedOut.decider())
          .isEqualTo("lock-timeout");
      assertThat(decided.exit())
          .isZero();
      assertThat(decided.decider())
          .isEqualTo("D1");
    } finally {
      LeftSessions.unloadIfLoaded(id);
    }
  }

  @Test
  void loadFromaPidNamespaceThatKeptTheHostsProcIsRefusedNamingWhy() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .build()) {
      HelperRun run = helper.run(List.of("/usr/bin/unshare", "--pid", "--fork", "--kill-child"), HelperBodies.READING_EVERYTHING,
          "load", id);

      assertThat(run.exit())
          .isEqualTo(73);
      assertThat(run.err())
          .contains("warden-load-refused: /proc does not belong to the pid namespace of the caller");
      assertThat(helper.listed(id))
          .isFalse();
    }
  }

  @Test
  void unloadOfAnOriginWhoseProfilesAreGoneAnswersFromStepZeroAndRemovesTheOriginAndTheLock() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .build()) {
      HelperRun loaded = helper.run(HOST, HelperBodies.READING_EVERYTHING, "load", id);
      boolean published = Files.exists(helper.origin(id));
      Files.writeString(helper.profiles(), "");

      HelperRun run = helper.run(HOST, "", "unload", id);

      assertThat(loaded.exit())
          .isZero();
      assertThat(published)
          .isTrue();
      assertThat(run.exit())
          .isZero();
      assertThat(run.decider())
          .isEqualTo("step0");
      assertThat(helper.origin(id))
          .doesNotExist();
      assertThat(helper.lock(id))
          .doesNotExist();
    }
  }

  @Test
  void stepOneOveraFifoaSymlinkaDirectoryOraRootFileReturnsAtOnceAsNoLock() throws Exception {
    Path heldTarget = scratch.resolve("held");
    Files.writeString(heldTarget, "");
    Process holder = TestProcesses.start(List.of("/usr/bin/perl", "-e",
        "use Fcntl; $| = 1; open(my $f, '+<', $ARGV[0]) or die; fcntl($f, F_SETLKW, pack('s s x4 q q i x4', F_WRLCK, 0, 0, 0, 0))"
            + " or die; print qq(held\\n); sleep 60", heldTarget.toString()));
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .build()) {
      awaitOutput(holder);
      List<String> deciders = new ArrayList<>();
      List<Duration> elapsed = new ArrayList<>();
      for (String shape : List.of("fifo", "symlink", "directory", "root-file")) {
        String id = GeneratedPolicyHelper.newSessionId();
        Path name = helper.store()
            .resolve(id + ".lock");
        switch (shape) {
          case "fifo" -> DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/mkfifo", name.toString())));
          case "symlink" -> Files.createSymbolicLink(name, heldTarget);
          case "directory" -> Files.createDirectory(name);
          default -> root("/usr/bin/install", "-m", "0644", "/dev/null", name.toString());
        }
        helper.list(id);
        HelperRun run = helper.run(HOST, "", "unload", id, "5000");
        deciders.add(shape + " " + run.exit() + " " + run.decider());
        elapsed.add(run.elapsed());
      }

      assertThat(deciders)
          .containsExactly("fifo 0 D1", "symlink 0 D1", "directory 0 D1", "root-file 0 D1");
      assertThat(elapsed)
          .allSatisfy(each -> assertThat(each)
              .isLessThan(Duration.ofSeconds(3)));
    } finally {
      holder.destroyForcibly();
    }
  }

  @Test
  void everyNonAnswerFromTheUnitReachesTheOriginAndaVerdictThatIsNotLastIsNotTaken() throws Exception {
    List<String> answers = new ArrayList<>();
    for (String unit : List.of("echo 'warden-unload-verdict: 77'\nexit 77\n", "echo 'warden-unload-verdict: 78'\nexit 78\n",
        "exit 1\n", "/usr/bin/sed -i '/-ID /d' '" + GeneratedPolicyHelper.PROFILES_PLACEHOLDER
            + "'\necho 'warden-unload-verdict: 0'\necho trailing\n")) {
      String id = GeneratedPolicyHelper.newSessionId();
      try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
          .fakeParser(Duration.ZERO)
          .systemdRun("#!/bin/sh\n" + unit.replace("ID", id))
          .build()) {
        HelperRun run = helper.run(List.of("/usr/bin/unshare", "--pid", "--fork", "--mount-proc", "--kill-child", "/bin/sh", "-c",
            "\"$0\" load \"$1\" && exec \"$0\" unload \"$1\" 5000"), HelperBodies.READING_EVERYTHING, id);
        answers.add(run.exit() + " " + run.decider());
      }
    }

    assertThat(answers)
        .containsExactly("0 D3", "0 D3", "0 D3", "0 step0");
  }

  @Test
  void unitThatIgnoresTermIsKilledBeforeTheDeadlineAndTheCallGoesOnToTheOrigin() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .systemdRun("#!/bin/sh\ntrap '' TERM\nexec /bin/sleep 30\n")
        .build()) {
      helper.list(id);

      HelperRun run = helper.run(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, "", "unload", id, "5000");

      assertThat(run.exit())
          .isEqualTo(77);
      assertThat(run.decider())
          .isEqualTo("last");
      assertThat(run.elapsed())
          .isLessThan(Duration.ofSeconds(6));
    }
  }

  @Test
  void callWithLessThanTheMinimumBudgetLeftStartsNoUnit() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    Path started = scratch.resolve("unit-started");
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .systemdRun("#!/bin/sh\n: > '" + started + "'\nexit 1\n")
        .build()) {
      helper.list(id);

      HelperRun run = helper.run(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, "", "unload", id, "2500");

      assertThat(run.decider())
          .isIn("D3", "last");
      assertThat(started)
          .doesNotExist();
    }
  }

  @Test
  void unloadDuringaPendingLoadWaitsForItAndDecidesInTheInitialNamespace() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ofSeconds(2))
        .build()) {
      StartedHelperRun load = helper.start(HOST, HelperBodies.READING_EVERYTHING, "load", id);
      HeldLocks.awaitHeld(helper.lock(id), LOCK_LIMIT, load);

      HelperRun run = helper.run(HOST, "", "unload", id);
      HelperRun loaded = load.finished(APPEAR_LIMIT);

      assertThat(loaded.exit())
          .isZero();
      assertThat(run.exit())
          .isZero();
      assertThat(run.decider())
          .isEqualTo("D1");
    }
  }

  @Test
  void helperWhoseParentIgnoresHupFinishesItsActionWhenaHupArrives() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .seam(SCAN_START, "  Time::HiRes::sleep(3);\n" + SCAN_START)
        .build()) {
      helper.list(id);
      StartedHelperRun started = helper.start(List.of("/usr/bin/perl", "-e", "$SIG{HUP} = \"IGNORE\"; exec @ARGV"), "", "unload", id);
      awaitProcess(id, false);
      long decider = awaitProcess(id, true);

      root("/bin/kill", "-HUP", String.valueOf(decider));
      HelperRun run = started.finished(APPEAR_LIMIT);

      assertThat(run.exit() + " " + run.decider())
          .isEqualTo("0 D1");
      assertThat(helper.listed(id))
          .isFalse();
      assertThat(helper.workDirectories())
          .isEmpty();
    }
  }

  private static String shellPhaseEndedBy(GeneratedPolicyHelper helper, String id, String signal) throws Exception {
    final List<Path> before = helper.workDirectories();
    StartedHelperRun started = helper.start(List.of("/bin/sh", "-c", "/bin/sleep 3 | \"$0\" \"$@\""), "", "dump", id);
    long shell = awaitShellPhase(helper, id, before.size());
    root("/bin/kill", signal, String.valueOf(shell));
    HelperRun run = started.finished(APPEAR_LIMIT);
    boolean removed = helper.workDirectories()
        .size() == before.size();
    return "exit=" + run.exit() + " work-directory=" + (removed ? "removed" : "left");
  }

  private static long awaitShellPhase(GeneratedPolicyHelper helper, String id, int workDirectoriesBefore) throws IOException {
    long deadline = System.nanoTime() + APPEAR_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      Optional<Long> shell = shellOf(helper, id);
      if (shell.isPresent() && helper.workDirectories()
          .size() > workDirectoriesBefore) {
        return shell.get();
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
    throw new IllegalStateException("VOID: no shell phase of a dump of " + id + " with its work directory");
  }

  private static Optional<Long> shellOf(GeneratedPolicyHelper helper, String id) throws IOException {
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        try {
          String commandLine = Files.readString(entry.resolve("cmdline"), StandardCharsets.ISO_8859_1);
          if (commandLine.equals("/bin/sh\0" + helper.helper() + "\0dump\0" + id + "\0")) {
            return Optional.of(Long.parseLong(entry.getFileName()
                .toString()));
          }
        } catch (IOException | NumberFormatException gone) {
          continue;
        }
      }
    }
    return Optional.empty();
  }

  private static List<Path> endedBy(GeneratedPolicyHelper helper, String id, String signal) throws Exception {
    helper.list(id);
    final StartedHelperRun run = helper.start(HOST, "", "unload", id);
    awaitProcess(id, false);
    long decider = awaitProcess(id, true);
    SandboxedPayloadRows.pause(SETTLE);
    root("/bin/kill", signal, String.valueOf(decider));
    run.finished(APPEAR_LIMIT);
    return helper.workDirectories();
  }

  private static long awaitProcess(String id, boolean root) throws IOException {
    long deadline = System.nanoTime() + APPEAR_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      Optional<Long> found = processOf(id, root);
      if (found.isPresent()) {
        return found.get();
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
    throw new IllegalStateException("no " + (root ? "deciding" : "canary") + " process of " + id);
  }

  private static Optional<Long> processOf(String id, boolean root) throws IOException {
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        if (!name.matches("[0-9]+")) {
          continue;
        }
        try {
          String commandLine = Files.readString(entry.resolve("cmdline"), StandardCharsets.ISO_8859_1);
          boolean perl = commandLine.startsWith("/usr/bin/perl\0-e\0") && commandLine.contains("\0" + id + "\0");
          boolean rootOwned = Files.readString(entry.resolve("status"))
              .lines()
              .anyMatch(line -> line.matches("Uid:\\s+0\\s.*"));
          if (perl && rootOwned == root) {
            return Optional.of(Long.parseLong(name));
          }
        } catch (IOException gone) {
          continue;
        }
      }
    }
    return Optional.empty();
  }

  private static void awaitOutput(Process process) throws IOException {
    if (process.getInputStream()
        .read() < 0) {
      throw new IllegalStateException("the lock holder ended before it held its lock");
    }
  }

  private static boolean lockFree(Path lock) throws IOException {
    return TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/bin/flock", "-n", lock.toString(), "/bin/true"))
        .exitCode() == 0;
  }

  private static void root(String... command) throws IOException {
    List<String> withSudo = new ArrayList<>(List.of("/usr/bin/sudo", "-n"));
    withSudo.addAll(List.of(command));
    DescriptorExhaustionProbe.requireZero(TestProcesses.run(withSudo));
  }
}
