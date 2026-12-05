package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class OsSandboxedProcessLauncherReleaseEnforcementTest {

  private static final String STARTED = "sandboxed process started";
  private static final String PROXY_STOPPED = "proxy stopped";
  private static final Duration CHILDREN_FORKED = Duration.ofMillis(1500);
  private static final List<Long> FORKING_FAILURE_PAUSES_MICROS = List.of(0L, 100L, 300L, 1000L, 3000L, 20000L, 100000L);
  private static final int FAILED_LAUNCHES = 42;
  private static final int REPARENTED_LAUNCHES = 5;
  private static final Duration LEFT_LIMIT = Duration.ofSeconds(3);
  private static final int STOP_RACES = 40;
  private static final String LOGGING_TERM_CHILD =
      """
      trap 'if [ -e forced-returned ]; then echo term late; elif [ -e forced-entered ]; then echo term during; else echo term before; fi; exit' TERM
      while :; do /bin/sleep 1 & wait $!; done
      """;

  static Stream<Arguments> startedReportFailures() {
    return Stream.of(
        Arguments.of("a runtime failure", new IllegalStateException("report refused")),
        Arguments.of("an error between the start and the return", new StubError()),
        Arguments.of("a checked failure", new CheckedFailure("a consumer written in Kotlin may throw this"))
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("startedReportFailures")
  void failedStartedReportLeavesNoProcessNoProfileAndNoListener(String shape, Throwable reportFailure, @TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", SandboxedPayloadRows.forkingSleepers(token), 0);
    List<List<String>> whileRunning = new ArrayList<>();
    Consumer<String> consumer = message -> {
      if (message.startsWith(STARTED)) {
        SandboxedPayloadRows.pause(CHILDREN_FORKED);
        try {
          whileRunning.add(SandboxedPayloadRows.carrying(token));
        } catch (IOException failed) {
          throw new UncheckedIOException(failed);
        }
        rethrow(reportFailure);
      }
    };

    final List<String> profiles = SandboxedPayloadRows.profiles();
    final List<String> listeners = ListeningPorts.ofThisJvm();

    Throwable thrown = catchThrowable(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), consumer)
        .launch(request));

    List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
    SandboxedPayloadRows.destroyEachListed(left);
    assertThat(thrown)
        .isSameAs(reportFailure);
    assertThat(whileRunning.getFirst())
        .hasSizeGreaterThanOrEqualTo(2);
    assertThat(left)
        .isEmpty();
    assertThat(SandboxedPayloadRows.profiles())
        .isEqualTo(profiles);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listeners);
  }

  @Test
  void launchFailingOnItsStartedReportOnceThePayloadStoppedForkingLeavesNoProcess(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<String> left = new ArrayList<>();
    for (int loop = 0; loop < FAILED_LAUNCHES; loop++) {
      String token = SandboxedPayloadRows.token();
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "forked-" + loop,
          SandboxedPayloadRows.forkingSleepers(token), 0);
      AtomicInteger childrenAtTheFailure = new AtomicInteger();

      Throwable thrown = catchThrowable(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
        if (message.startsWith(STARTED)) {
          childrenAtTheFailure.set(childrenOnceForked(pidOf(message), 2));
          throw new IllegalStateException("report refused");
        }
      })
          .launch(request));

      List<String> live = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
      SandboxedPayloadRows.destroyEachListed(live);
      assertThat(thrown)
          .isInstanceOf(IllegalStateException.class);
      assertThat(childrenAtTheFailure)
          .hasValue(2);
      if (!live.isEmpty()) {
        left.add("launch " + loop + " " + live);
      }
    }

    assertThat(left)
        .isEmpty();
  }

  @Test
  void launchFailingWhileThePayloadForksLeavesNoProcessOutsideItsSandboxAndNoProxyAccepting(@TempDir Path scratchParameter)
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path escape = Files.createDirectory(scratch.resolve("escape"));
    Process outside = TestProcesses.start(List.of("/bin/sh", "-c", probingChild(escape), "outside"));
    final boolean controlWrote = awaitAnEntry(escape);
    outside.destroyForcibly();
    outside.waitFor();
    List<Path> writtenFromOutside;
    try (Stream<Path> entries = Files.list(escape)) {
      writtenFromOutside = entries.toList();
    }
    List<String> problems = new ArrayList<>();
    List<Integer> reparentedSurvivors = new ArrayList<>();
    for (int loop = 0; loop < REPARENTED_LAUNCHES; loop++) {
      String token = SandboxedPayloadRows.token();
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "reparented-" + loop, List.of("/bin/sh", "-c",
          "( /bin/sh -c \"$0\" " + token + " & ) ; /bin/sleep " + token, probingChild(escape)), 0);
      reparentedSurvivors.add(failedWhileProbing(request, token, loop, Duration.ZERO, true, true, problems));
    }
    List<Integer> forkingSurvivors = new ArrayList<>();
    for (int loop = 0; loop < FAILED_LAUNCHES; loop++) {
      long pauseMicros = FORKING_FAILURE_PAUSES_MICROS.get(loop % FORKING_FAILURE_PAUSES_MICROS.size());
      String token = SandboxedPayloadRows.token();
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "forking-" + loop, List.of("/bin/sh", "-c",
          "for i in 1 2 3 4 5 6; do /bin/sh -c \"$0\" " + token + " & done; wait", probingChild(escape)), 0);
      forkingSurvivors.add(failedWhileProbing(request, token, loop, Duration.ofNanos(pauseMicros * 1000), loop == 0, false, problems));
    }
    System.out.println("survivors per failed launch, reparented before the walk " + reparentedSurvivors + ", forking "
        + forkingSurvivors);

    assertThat(controlWrote)
        .isTrue();
    assertThat(reparentedSurvivors)
        .allMatch(count -> count > 0);
    assertThat(problems)
        .isEmpty();
    try (Stream<Path> escaped = Files.list(escape)) {
      assertThat(escaped)
          .containsExactlyInAnyOrderElementsOf(writtenFromOutside);
    }
  }

  private static void awaitTheFirstProberReparented(Path log) {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    try {
      long prober = Files.readAllLines(log)
          .stream()
          .filter(line -> line.startsWith("tried "))
          .mapToLong(line -> Long.parseLong(line.substring("tried ".length())
              .strip()))
          .findFirst()
          .orElseThrow();
      while (ProcessHandle.of(prober)
          .flatMap(ProcessHandle::parent)
          .map(ProcessHandle::pid)
          .filter(parent -> parent == 1L)
          .isEmpty() && System.nanoTime() - deadline < 0) {
        LockSupport.parkNanos(Duration.ofMillis(5)
            .toNanos());
      }
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static int failedWhileProbing(SandboxLaunchRequest request, String token, int loop, Duration pause, boolean afterFirstProbe,
      boolean onceReparented, List<String> problems) throws IOException {
    Path log = request.logFile()
        .toPath();
    List<Integer> ports = new ArrayList<>();
    List<Boolean> acceptedBefore = new ArrayList<>();
    catchThrowable(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
      if (message.startsWith(STARTED)) {
        acceptedBefore.add(acceptsOn(ports.getFirst()));
        if (afterFirstProbe) {
          awaitFirstProbe(log);
          if (onceReparented) {
            awaitTheFirstProberReparented(log);
          }
        } else {
          SandboxedPayloadRows.pause(pause);
        }
        throw new IllegalStateException("report refused");
      }
    })
        .launch(request));

    boolean probedInside = Files.readAllLines(log)
        .stream()
        .anyMatch(line -> line.startsWith("tried "));
    int linesAtTheFailure = Files.readAllLines(log)
        .size();
    List<String> survivors = SandboxedPayloadRows.carryingAfter(token, LEFT_LIMIT);
    for (String survivor : survivors) {
      String pid = survivor.split("\\s+")[0];
      if (!survivor.contains("tried") || !probedSince(log, linesAtTheFailure, pid)) {
        problems.add(request.logFile()
            .getName() + " " + loop + " survivor that did not probe from inside " + survivor);
      }
    }
    SandboxedPayloadRows.destroyEachListed(survivors);
    if (afterFirstProbe && !probedInside) {
      problems.add(request.logFile()
          .getName() + " " + loop + " failed before any probe ran inside");
    }
    if (!acceptedBefore.equals(List.of(true)) || acceptsOn(ports.getFirst())) {
      problems.add(request.logFile()
          .getName() + " " + loop + " proxy accepted before " + acceptedBefore + " and after the failure");
    }
    return survivors.size();
  }

  private static String probingChild(Path directory) {
    return "while :; do echo \"tried $$\"; true > " + directory + "/escape-$$; /bin/sleep 0.2; done";
  }

  private static long pidOf(String startedReport) {
    return Long.parseLong(startedReport.substring(startedReport.indexOf("pid=") + "pid=".length())
        .strip());
  }

  private static int childrenOnceForked(long pid, int expected) {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    int children = 0;
    while (children < expected && System.nanoTime() - deadline < 0) {
      children = (int) ProcessHandle.of(pid)
          .stream()
          .flatMap(ProcessHandle::children)
          .count();
      LockSupport.parkNanos(Duration.ofMillis(5)
          .toNanos());
    }
    return children;
  }

  private static boolean awaitAnEntry(Path directory) throws IOException {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (System.nanoTime() - deadline < 0) {
      try (Stream<Path> entries = Files.list(directory)) {
        if (entries.findAny()
            .isPresent()) {
          return true;
        }
      }
      LockSupport.parkNanos(Duration.ofMillis(20)
          .toNanos());
    }
    return false;
  }

  private static void awaitFirstProbe(Path log) {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    try {
      while (Files.readAllLines(log)
          .stream()
          .noneMatch(line -> line.startsWith("tried ")) && System.nanoTime() - deadline < 0) {
        LockSupport.parkNanos(Duration.ofMillis(10)
            .toNanos());
      }
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static boolean probedSince(Path log, int lines, String pid) throws IOException {
    long deadline = System.nanoTime() + LEFT_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      List<String> all = Files.readAllLines(log);
      if (all.subList(Math.min(lines, all.size()), all.size())
          .contains("tried " + pid)) {
        return true;
      }
      LockSupport.parkNanos(Duration.ofMillis(50)
          .toNanos());
    }
    return false;
  }

  private static boolean acceptsOn(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }

  @Test
  void termRacingForcedDestroyOnMacIsHandledByNoPayloadProcessOnceTheForcedCallReturned(@TempDir Path scratchParameter)
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    List<String> late = new ArrayList<>();
    int during = 0;
    int handledTerms = 0;
    int sawMarkers = 0;
    for (int race = 0; race < STOP_RACES; race++) {
      String token = SandboxedPayloadRows.token();
      Path root = Files.createDirectories(scratch.resolve("race-" + race));
      Files.createFile(root.resolve("marker-visible"));
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "race-" + race, List.of("/bin/sh", "-c",
          "[ -e marker-visible ] && echo sees-markers; trap : TERM; /bin/sh -c \"$0\" & /bin/sh -c \"$0\" & /bin/sleep " + token
              + " & while :; do /bin/sleep 1 & wait $!; done",
          LOGGING_TERM_CHILD), 0, List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ)));
      SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), _ -> {})
          .launch(request);
      SandboxedPayloadRows.pause(Duration.ofMillis(300));
      final Thread closing = Thread.ofPlatform()
          .start(() -> catchThrowable(process::close));
      SandboxedPayloadRows.pause(Duration.ofNanos(ThreadLocalRandom.current()
          .nextLong(0, 20_000_000)));
      Files.createFile(root.resolve("forced-entered"));
      catchThrowable(process::destroyForcibly);
      Files.createFile(root.resolve("forced-returned"));
      closing.join(Duration.ofSeconds(10));
      process.close();
      SandboxedPayloadRows.pause(Duration.ofMillis(200));
      List<String> lines = Files.readAllLines(request.logFile()
          .toPath());
      sawMarkers += lines.contains("sees-markers") ? 1 : 0;
      for (String line : lines) {
        handledTerms += line.startsWith("term ") ? 1 : 0;
        during += line.equals("term during") ? 1 : 0;
        if (line.equals("term late")) {
          late.add("race " + race + " handled a TERM once the forced call had returned");
        }
      }
      List<String> left = SandboxedPayloadRows.carryingAfter(token, LEFT_LIMIT);
      SandboxedPayloadRows.destroyEachListed(left);
      assertThat(left)
          .isEmpty();
    }
    System.out.println("OBSERVED terms handled " + handledTerms + ", during the forced call " + during);

    assertThat(sawMarkers)
        .isEqualTo(STOP_RACES);
    assertThat(handledTerms)
        .isPositive();
    assertThat(late)
        .isEmpty();
  }

  @Test
  void failedStartedAndStopReportsCarryTheStopAndLeaveNothing(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", SandboxedPayloadRows.forkingSleepers(token), 0);
    IllegalStateException stopFailure = new IllegalStateException("stop report refused");
    IllegalStateException startedFailure = new IllegalStateException("started report refused");

    Throwable thrown = catchThrowable(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      if (message.startsWith(STARTED)) {
        SandboxedPayloadRows.pause(CHILDREN_FORKED);
        throw startedFailure;
      }
      if (message.startsWith(PROXY_STOPPED)) {
        throw stopFailure;
      }
    })
        .launch(request));

    List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
    SandboxedPayloadRows.destroyEachListed(left);
    assertThat(thrown)
        .isSameAs(startedFailure)
        .hasSuppressedException(stopFailure);
    assertThat(left)
        .isEmpty();
  }

  @Test
  void closeWhoseConsumerFailsOnTheProxyStopLeavesNothing(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", SandboxedPayloadRows.forkingSleepers(token), 0);
    IllegalStateException stopFailure = new IllegalStateException("stop report refused");
    final List<String> profiles = SandboxedPayloadRows.profiles();
    final List<String> listeners = ListeningPorts.ofThisJvm();
    SandboxedProcess launched = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      if (message.startsWith(PROXY_STOPPED)) {
        throw stopFailure;
      }
    })
        .launch(request);
    SandboxedPayloadRows.pause(CHILDREN_FORKED);

    Throwable thrown = catchThrowable(launched::close);

    List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
    SandboxedPayloadRows.destroyEachListed(left);
    assertThat(thrown)
        .isSameAs(stopFailure);
    assertThat(left)
        .isEmpty();
    assertThat(SandboxedPayloadRows.profiles())
        .isEqualTo(profiles);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listeners);
  }

  @Test
  void closeEndsChildIgnoringTermInsideTheSandbox(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", List.of("/bin/sh", "-c",
        "trap '' TERM; /bin/sleep " + token + " & trap - TERM; wait"), 0);
    SandboxedProcess launched = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request);
    SandboxedPayloadRows.pause(CHILDREN_FORKED);
    final List<String> whileRunning = SandboxedPayloadRows.carrying(token);

    launched.close();

    List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
    SandboxedPayloadRows.destroyEachListed(left);
    assertThat(whileRunning)
        .isNotEmpty();
    assertThat(left)
        .isEmpty();
  }

  @Test
  void closeOnAnInterruptedThreadLeavesNothingReportsAndKeepsTheStatus(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", SandboxedPayloadRows.forkingSleepers(token), 0);
    List<String> reported = new ArrayList<>();
    final List<String> profiles = SandboxedPayloadRows.profiles();
    final List<String> listeners = ListeningPorts.ofThisJvm();
    SandboxedProcess launched = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), reported::add)
        .launch(request);
    SandboxedPayloadRows.pause(CHILDREN_FORKED);
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(launched::close);
    boolean status = Thread.interrupted();

    List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
    SandboxedPayloadRows.destroyEachListed(left);
    assertThat(thrown)
        .isNull();
    assertThat(status)
        .isTrue();
    assertThat(reported)
        .anyMatch(message -> message.startsWith(PROXY_STOPPED));
    assertThat(left)
        .isEmpty();
    assertThat(SandboxedPayloadRows.profiles())
        .isEqualTo(profiles);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listeners);
  }

  @Test
  void closeInterruptedAnywhereInItsRunThrowsNothingKeepsTheStatusAndLeavesNothing(@TempDir Path scratchParameter)
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    final List<String> profiles = SandboxedPayloadRows.profiles();
    final List<String> listeners = ListeningPorts.ofThisJvm();
    List<String> problems = new ArrayList<>();
    long closeMicros = Long.MAX_VALUE;
    int interruptedWhileClosing = 0;
    for (int run = -3; run < 200; run++) {
      String token = SandboxedPayloadRows.token();
      SandboxedProcess launched = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
          .launch(SandboxedPayloadRows.request(scratch, "interrupted-close-" + run,
              List.of("/bin/sleep", token), 0));
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      if (run < 0) {
        long begun = System.nanoTime();
        launched.close();
        closeMicros = Math.min(closeMicros, (System.nanoTime() - begun) / 1000);
        continue;
      }
      AtomicReference<Throwable> thrown = new AtomicReference<>();
      AtomicBoolean kept = new AtomicBoolean();
      AtomicBoolean closed = new AtomicBoolean();
      CountDownLatch sent = new CountDownLatch(1);
      Thread closer = Thread.ofPlatform()
          .start(() -> {
            thrown.set(catchThrowable(launched::close));
            closed.set(true);
            awaitThroughInterrupts(sent);
            kept.set(Thread.currentThread()
                .isInterrupted());
          });
      LockSupport.parkNanos(closeMicros * 1200 * (run % 50) / 49);
      if (!closed.get()) {
        interruptedWhileClosing++;
      }
      closer.interrupt();
      sent.countDown();
      closer.join(Duration.ofSeconds(30));
      List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
      SandboxedPayloadRows.destroyEachListed(left);
      if (thrown.get() != null || !kept.get() || !left.isEmpty()) {
        problems.add("run " + run + " thrown=" + thrown.get() + " interruptKept=" + kept.get() + " left=" + left);
      }
    }

    System.out.println("OBSERVED close took " + closeMicros + " us, interrupted while closing " + interruptedWhileClosing
        + " of 200");

    assertThat(problems)
        .isEmpty();
    assertThat(SandboxedPayloadRows.profiles())
        .isEqualTo(profiles);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listeners);
  }

  @Test
  void consumerFailingOnEveryMessageLeavesNothing(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", SandboxedPayloadRows.forkingSleepers(token), 0);
    final List<String> profiles = SandboxedPayloadRows.profiles();
    final List<String> listeners = ListeningPorts.ofThisJvm();

    Throwable thrown = catchThrowable(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      throw new IllegalStateException("report refused");
    })
        .launch(request));

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class);
    assertThat(SandboxedPayloadRows.carrying(token))
        .isEmpty();
    assertThat(SandboxedPayloadRows.profiles())
        .isEqualTo(profiles);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listeners);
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

  private static void rethrow(Throwable failure) {
    if (failure instanceof CheckedFailure checked) {
      checked.throwUndeclared();
    }
    if (failure instanceof Error error) {
      throw error;
    }
    throw (RuntimeException) failure;
  }
}
