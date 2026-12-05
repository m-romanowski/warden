package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

class LaunchedAppsTest {

  private static final String THIS_JVM = Long.toHexString(new SecureRandom()
      .nextLong());
  private static final String APPLICATION = "warden-test-application-" + THIS_JVM;
  private static final String HELPER_PREFIX = "warden-test-helper-" + THIS_JVM + ".";
  private static final String HELPER = HELPER_PREFIX + "one";
  private static final Duration ADMISSION_LIMIT = Duration.ofSeconds(10);
  private static final int EXIT_WITHOUT_ARGUMENTS = 2;
  private static final Map<String, List<String>> APPLICATION_AND_HELPER = Map.of(APPLICATION, List.of(HELPER_PREFIX));
  private static final String FAKE_APPLICATION =
      """
      #include <fcntl.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <unistd.h>
      #include <sys/wait.h>
      static char terminated[4096];
      static void on_term(int signal) {
        close(open(terminated, O_CREAT | O_WRONLY, 0600));
        _exit(0);
      }
      static void on_term_slowly(int signal) {
        sleep(1);
        on_term(signal);
      }
      int main(int argc, char **argv) {
        if (argc < 4) return 2;
        snprintf(terminated, sizeof terminated, "%s.terminated", argv[0]);
        if (atoi(argv[1]) == 1) signal(SIGTERM, SIG_IGN);
        if (atoi(argv[1]) == 2) signal(SIGTERM, on_term);
        if (atoi(argv[1]) == 3) signal(SIGTERM, on_term_slowly);
        char ready[4096];
        snprintf(ready, sizeof ready, "%s.ready.%d", argv[0], getpid());
        close(open(ready, O_CREAT | O_WRONLY, 0600));
        sleep(atoi(argv[2]));
        if (argc > 4 && fork() == 0) {
          execl(argv[4], argv[4], argc > 5 ? argv[5] : "0", "0", "30", (char *) 0);
          _exit(127);
        }
        if (argc > 4) {
          int status;
          wait(&status);
        }
        sleep(atoi(argv[3]));
        return 0;
      }
      """;

  private static final String TERMINATION_CHAIN =
      """
      #include <fcntl.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <unistd.h>
      static char *helper;
      static int depth;
      static void on_term(int signal) {
        if (depth > 0 && fork() == 0) {
          sigset_t none;
          sigemptyset(&none);
          sigprocmask(SIG_SETMASK, &none, 0);
          char next[16];
          snprintf(next, sizeof next, "%d", depth - 1);
          execl(helper, helper, next, helper, (char *) 0);
          _exit(127);
        }
        depth = 0;
      }
      int main(int argc, char **argv) {
        if (argc < 3) return 2;
        depth = atoi(argv[1]);
        helper = argv[2];
        signal(SIGTERM, on_term);
        char ready[4096];
        snprintf(ready, sizeof ready, "%s.ready.%d", argv[0], getpid());
        close(open(ready, O_CREAT | O_WRONLY, 0600));
        for (int i = 0; i < 120; i++) sleep(1);
        return 0;
      }
      """;

  private static final String EXITS_AT_ONCE = "int main(void) { return 7; }\n";
  private static final String SLEEPS_PAST_THE_BOUND = "#include <unistd.h>\nint main(void) { sleep(20); return 0; }\n";
  private static final Duration SHORT_BOUND = Duration.ofSeconds(2);

  private final List<Process> started = new ArrayList<>();
  private final Map<Process, String> startedBinaries = new LinkedHashMap<>();

  @AfterEach
  void killWhatTheCaseStarted() {
    started.forEach(TestProcesses::killProcessGroup);
  }

  @Test
  void admissionFailsAtItsBoundWithEveryAttemptsOutcome(@TempDir Path scratch) throws IOException {
    Path exitsAtOnce = ServiceRoutes.compile(scratch, "exits-at-once", EXITS_AT_ONCE);

    Throwable refused = catchThrowable(() -> admitted(exitsAtOnce, SHORT_BOUND));

    assertThat(refused)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("\"exit 7\"")
        .hasMessageContaining("\"exit 2\"");
  }

  @Test
  void admissionNamesTheAttemptTheBoundCutsOff(@TempDir Path scratch) throws IOException {
    Path sleeps = ServiceRoutes.compile(scratch, "sleeps-past-the-bound", SLEEPS_PAST_THE_BOUND);
    Instant start = Instant.now();

    Throwable refused = catchThrowable(() -> admitted(sleeps, SHORT_BOUND));

    assertThat(refused)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("\"still running at the bound\"");
    assertThat(Duration.between(start, Instant.now()))
        .isLessThan(SHORT_BOUND.plusSeconds(2));
  }

  @Test
  void launchedAppsSparesWhatRanBeforeAndKillsWhatAppeared(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    Process before = started(List.of(application.toString(), "0", "0", "30"), scratch);
    Process during;
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      during = started(List.of(application.toString(), "0", "0", "30"), scratch);
    }

    assertThat(gone(during.toHandle()))
        .isTrue();
    assertThat(before.isAlive())
        .isTrue();
  }

  @Test
  void launchedAppsSparesServiceThatAppFromBeforeTheCaseStarts(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    Path helper = admittedCompile(scratch, HELPER, FAKE_APPLICATION);
    Process before = started(List.of(application.toString(), "0", "1", "30", helper.toString()), scratch);
    List<ProcessHandle> helpers;
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      awaitReady(helper);
      helpers = before.children()
          .toList();
    }

    assertThat(helpers)
        .isNotEmpty()
        .allSatisfy(service -> assertThat(service.isAlive())
            .isTrue());
  }

  @Test
  void launchedAppsKillsTheHelperOfAnAppThatAppeared(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    Path helper = admittedCompile(scratch, HELPER, FAKE_APPLICATION);
    List<ProcessHandle> helpers;
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      Process during = started(List.of(application.toString(), "0", "0", "30", helper.toString()), scratch);
      awaitReady(helper);
      helpers = during.children()
          .toList();
    }

    assertThat(helpers)
        .isNotEmpty()
        .allSatisfy(service -> assertThat(gone(service))
            .isTrue());
  }

  @Test
  void launchedAppsAsksAppsToTerminateBeforeItKillsThem(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      started(List.of(application.toString(), "2", "0", "30"), scratch);
      awaitReady(application);
    }

    assertThat(scratch.resolve(APPLICATION + ".terminated"))
        .exists();
  }

  @Test
  void launchedAppsCloseStaysWithinItsLimitWhenAppsStartHelpersAsTheyAreAskedToTerminate(@TempDir Path scratch)
      throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, TERMINATION_CHAIN);
    Path helper = admitted(Files.copy(application, scratch.resolve(HELPER)));
    LaunchedApps watched = LaunchedApps.watch(APPLICATION_AND_HELPER);
    for (int count = 0; count < 3; count++) {
      started(List.of(application.toString(), "3", helper.toString()), scratch);
    }
    awaitReady(application, 3);
    long closing = System.nanoTime();
    try {
      watched.close();
      Duration took = Duration.ofNanos(System.nanoTime() - closing);

      assertThat(took)
          .isLessThan(LaunchedApps.CLOSE_LIMIT.plusSeconds(1));
      assertThat(runningFrom(scratch))
          .isEmpty();
    } finally {
      runningFrom(scratch)
          .forEach(ProcessHandle::destroyForcibly);
    }
  }

  @Test
  void launchedAppsSparesHelperNamedProcessThatNoWatchedAppStarted(@TempDir Path scratch) throws IOException {
    Path helper = admittedCompile(scratch, HELPER, FAKE_APPLICATION);
    List<ProcessHandle> helpers;
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      Process unrelated = started(List.of("/bin/sh", "-c", "\"$0\" 0 0 30; :", helper.toString()), scratch);
      awaitReady(helper);
      helpers = unrelated.children()
          .toList();
    }

    assertThat(helpers)
        .isNotEmpty()
        .allSatisfy(service -> assertThat(service.isAlive())
            .isTrue());
  }

  @Test
  void launchedAppsSparesProcessNamedLikeTheAppOutsideItsBundle(@TempDir Path scratch) throws IOException {
    Path lookalike = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    Process outside;
    Map<String, String> bundled = Map.of(APPLICATION, "/Bundle.app/Contents/MacOS/" + APPLICATION);
    try (LaunchedApps _ = LaunchedApps.watch(Map.of(APPLICATION, List.of()), bundled)) {
      outside = started(List.of(lookalike.toString(), "0", "0", "30"), scratch);
      awaitReady(lookalike);
    }

    assertThat(outside.isAlive())
        .isTrue();
  }

  @Test
  void launchedAppsGivesAppsTimeToTerminateBeforeItKillsThem(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      started(List.of(application.toString(), "3", "0", "30"), scratch);
      awaitReady(application);
    }

    assertThat(scratch.resolve(APPLICATION + ".terminated"))
        .exists();
  }

  @Test
  void launchedAppsKillsHelperThatIgnoresTerminationAfterItsAppExited(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    Path helper = admittedCompile(scratch, HELPER, FAKE_APPLICATION);
    List<ProcessHandle> helpers;
    try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
      Process during = started(List.of(application.toString(), "0", "0", "30", helper.toString(), "1"), scratch);
      awaitReady(helper);
      helpers = during.children()
          .toList();
    }

    assertThat(helpers)
        .isNotEmpty()
        .allSatisfy(service -> assertThat(gone(service))
            .isTrue());
  }

  @Test
  @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void launchedAppsFailsTheCaseWithinItsLimitWhenAnAppOutlivesEveryKill() {
    AtomicBoolean appeared = new AtomicBoolean();
    ProcessHandle unstoppable = new UnstoppableProcess(Integer.MAX_VALUE, "/nonexistent/" + APPLICATION);
    LaunchedApps watched = LaunchedApps.watch(APPLICATION_AND_HELPER, Map.of(),
        () -> appeared.get() ? Stream.of(unstoppable) : Stream.empty());
    appeared.set(true);
    long closing = System.nanoTime();

    Throwable left = catchThrowable(watched::close);
    Duration took = Duration.ofNanos(System.nanoTime() - closing);

    assertThat(left)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining(String.valueOf(Integer.MAX_VALUE));
    assertThat(took)
        .isLessThan(LaunchedApps.CLOSE_LIMIT.plusSeconds(1));
  }

  @Test
  void launchedAppsKillsAgainWhatOutlivesTheFirstKill() {
    AtomicBoolean appeared = new AtomicBoolean();
    ProcessHandle stubborn = new UnstoppableProcess(Integer.MAX_VALUE, "/nonexistent/" + APPLICATION, 2);
    LaunchedApps watched = LaunchedApps.watch(APPLICATION_AND_HELPER, Map.of(),
        () -> appeared.get() ? Stream.of(stubborn) : Stream.empty());
    appeared.set(true);

    watched.close();

    assertThat(stubborn.isAlive())
        .isFalse();
  }

  @Test
  void launchedAppsSparesProcessWhoseNameOnlyContainsHelperPrefix(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    Path lookalike = admittedCompile(scratch, "other-" + HELPER, FAKE_APPLICATION);
    List<ProcessHandle> helpers;
    try {
      try (LaunchedApps _ = LaunchedApps.watch(APPLICATION_AND_HELPER)) {
        Process during = started(List.of(application.toString(), "0", "0", "30", lookalike.toString()), scratch);
        awaitReady(lookalike);
        helpers = during.children()
            .toList();
      }

      assertThat(helpers)
          .isNotEmpty()
          .allSatisfy(service -> assertThat(service.isAlive())
              .isTrue());
    } finally {
      runningFrom(scratch)
          .forEach(ProcessHandle::destroyForcibly);
    }
  }

  @Test
  void launchedAppsCloseStaysWithinItsLimitForAppsIgnoringTermination(@TempDir Path scratch) throws IOException {
    Path application = admittedCompile(scratch, APPLICATION, FAKE_APPLICATION);
    LaunchedApps watched = LaunchedApps.watch(APPLICATION_AND_HELPER);
    List<Process> ignoring = new ArrayList<>();
    for (int count = 0; count < 5; count++) {
      ignoring.add(started(List.of(application.toString(), "1", "0", "60"), scratch));
    }
    awaitReady(application, 5);
    long closing = System.nanoTime();

    watched.close();
    Duration took = Duration.ofNanos(System.nanoTime() - closing);

    assertThat(took)
        .isLessThan(LaunchedApps.CLOSE_LIMIT.plusSeconds(1));
    assertThat(ignoring)
        .allSatisfy(process -> assertThat(gone(process.toHandle()))
            .isTrue());
  }

  private Process started(List<String> command, Path scratch) throws IOException {
    Process process = TestProcesses.startWithoutTheWrapper(command, scratch, Map.of());
    started.add(process);
    startedBinaries.put(process, command.getFirst());
    return process;
  }

  private static List<ProcessHandle> runningFrom(Path scratch) throws IOException {
    String directory = scratch.toRealPath()
        .toString();
    return ProcessHandle.allProcesses()
        .filter(process -> process.info()
            .command()
            .filter(command -> command.startsWith(directory) || command.startsWith(scratch.toString()))
            .isPresent())
        .filter(ProcessHandle::isAlive)
        .toList();
  }

  private static Path admittedCompile(Path scratch, String name, String source) throws IOException {
    return admitted(ServiceRoutes.compile(scratch, name, source));
  }

  private static Path admitted(Path binary) {
    return admitted(binary, ADMISSION_LIMIT);
  }

  private static Path admitted(Path binary, Duration limit) {
    Instant deadline = Instant.now()
        .plus(limit);
    String admittedOutcome = "exit " + EXIT_WITHOUT_ARGUMENTS;
    List<String> outcomes = new ArrayList<>();
    while ((outcomes.isEmpty() || !outcomes.getLast()
        .equals(admittedOutcome)) && Instant.now()
        .isBefore(deadline)) {
      outcomes.add(firstRun(binary, Duration.between(Instant.now(), deadline)));
      if (!outcomes.getLast()
          .equals(admittedOutcome)) {
        System.out.println("admission of " + binary + " refused, attempt " + outcomes.size() + ": " + outcomes.getLast());
        Duration left = Duration.between(Instant.now(), deadline);
        ServiceRoutes.sleep(left.isNegative() ? Duration.ZERO : Collections.min(List.of(Duration.ofMillis(100), left)));
      }
    }
    assertThat(outcomes)
        .endsWith(admittedOutcome);
    return binary;
  }

  private static String firstRun(Path binary, Duration left) {
    try {
      Process process = TestProcesses.startWithoutTheWrapper(List.of(binary.toString()));
      if (!process.waitFor(left.toMillis(), TimeUnit.MILLISECONDS)) {
        process.destroyForcibly()
            .waitFor();
        return "still running at the bound";
      }
      byte[] printed = process.getInputStream()
          .readAllBytes();
      String output = new String(printed, StandardCharsets.UTF_8)
          .strip();
      return output.isEmpty() ? "exit " + process.exitValue() : "exit " + process.exitValue() + " " + output;
    } catch (IOException notStarted) {
      return "not started: " + notStarted.getMessage();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      return "interrupted";
    }
  }

  private void awaitReady(Path executable) throws IOException {
    awaitReady(executable, 1);
  }

  private void awaitReady(Path executable, int count) throws IOException {
    Instant deadline = Instant.now()
        .plusSeconds(10);
    while (readyCount(executable) < count && Instant.now()
        .isBefore(deadline)) {
      ServiceRoutes.sleep(Duration.ofMillis(20));
    }
    assertThat(readinessOf(executable, count))
        .isEqualTo("ready");
  }

  private String readinessOf(Path executable, int count) throws IOException {
    long ready = readyCount(executable);
    if (ready >= count) {
      return "ready";
    }
    StringBuilder outcome = new StringBuilder(ready + " of " + count + " ready for " + executable.getFileName() + ", the case started");
    startedBinaries.forEach((process, binary) -> outcome.append(" pid ")
        .append(process.pid())
        .append(' ')
        .append(Path.of(binary)
            .getFileName())
        .append(process.isAlive() ? " alive" : " exited " + process.exitValue()));
    return outcome.toString();
  }

  private static long readyCount(Path executable) throws IOException {
    String prefix = executable.getFileName() + ".ready.";
    try (Stream<Path> entries = Files.list(executable.getParent())) {
      return entries.filter(entry -> String.valueOf(entry.getFileName())
              .startsWith(prefix))
          .count();
    }
  }

  private static boolean gone(ProcessHandle process) {
    try {
      process.onExit()
          .get(5, TimeUnit.SECONDS);
      return true;
    } catch (TimeoutException _) {
      return false;
    } catch (InterruptedException | ExecutionException unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }

}
