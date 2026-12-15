package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.LongStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.MAC)
class SandboxControlPlaneBindGuardTest {

  private static final SandboxTimeouts DEFAULTS = SandboxTimeouts.defaults();

  private static final String LISTEN_AND_NAME_ITSELF =
      "$| = 1; my $socket = IO::Socket::INET->new(LocalAddr => $ARGV[0], LocalPort => $ARGV[1], Listen => 1, ReuseAddr => 1)"
          + " or die qq(bind: $!\\n); print qq(listening $$\\n); sleep 30";
  private static final String LEAVE_THE_TREE =
      "my $first = fork; if ($first) { $SIG{TERM} = 'DEFAULT'; my $line = <STDIN>; exit 0 }"
          + " POSIX::setsid(); POSIX::_exit(0) if fork; ";
  private static final String LEAVE_THE_TREE_AND_EXIT =
      "POSIX::_exit(0) if fork; POSIX::setsid(); POSIX::_exit(0) if fork; ";
  private static final String FIRST_EXEC = "first-exec";
  private static final String HEADER = "printf 'Active Internet connections (including servers)\\n"
      + "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\\n'\n";
  private static final Duration SHORT_QUERY = Duration.ofMillis(300);
  private static final Duration SHORT_POLL = Duration.ofMillis(50);

  private Process listener;
  private long leftTheTree;

  @AfterEach
  void stopTheListener() throws InterruptedException {
    if (listener != null) {
      listener.destroyForcibly();
      listener.waitFor(10, TimeUnit.SECONDS);
    }
    if (leftTheTree != 0) {
      ProcessHandle.of(leftTheTree)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
  }

  @Test
  void guardDestroysProcessListeningOnTheWildcardAddressOfItsPortAndReportsIt() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS.withBindGuardLastUserWait(Duration.ofSeconds(10))
            .withBindGuardQueryTimeout(Duration.ofSeconds(10))), DEFAULTS.withBindGuardLastUserWait(Duration.ofSeconds(10))
            .withBindGuardQueryTimeout(Duration.ofSeconds(10)))) {
      boolean exited = listener.waitFor(30, TimeUnit.SECONDS);

      assertThat(exited)
          .isTrue();
      awaitReports(reported, 2);
    }

    assertThat(reported.getFirst())
        .contains("is bound to a non-loopback address", "Listening outside loopback: (wildcard address \"*\")");
    assertThat(reported.get(1))
        .contains("The kernel's last user of this socket was pid " + listener.pid());
    assertThat(reported.getLast())
        .contains("after the destroy: nothing listens outside loopback");
  }

  @Test
  void guardLeavesProcessListeningOnTheLoopbackAddressOfItsPortRunning() throws Exception {
    int port = freePort();
    listener = listening("127.0.0.1", port);
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      boolean exited = listener.waitFor(3, TimeUnit.SECONDS);

      assertThat(exited)
          .isFalse();
      assertThat(reported)
          .isEmpty();
    }
  }

  @Test
  void guardWhoseDiagnosticsFailOnTheViolationReportStillDestroysTheProcess() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        message -> {
          throw new IllegalStateException("diagnostics refused");
        }, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      boolean exited = listener.waitFor(10, TimeUnit.SECONDS);

      assertThat(exited)
          .isTrue();
    }
  }

  @Test
  void guardDestroysProcessWhoseSecondAddressOnThePortIsTheWildcard() throws Exception {
    int port = freePort();
    listener = listeningOnEach(port, "127.0.0.1", "0.0.0.0");
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      boolean exited = listener.waitFor(10, TimeUnit.SECONDS);

      assertThat(exited)
          .isTrue();
      awaitReports(reported, 1);
    }

    assertThat(reported.getFirst())
        .contains("(wildcard address \"*\")");
  }

  @Test
  void guardNamesChildListeningOnTheWildcardAsTheLastUserOfTheSocket() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sh", "-c",
        "/usr/bin/perl -MIO::Socket::INET -e '" + LISTEN_AND_NAME_ITSELF + "' 0.0.0.0 " + port + " & wait"));
    long child = pidIn(firstLineOf(listener));
    List<String> reported = new CopyOnWriteArrayList<>();
    Runnable tree = () -> ProcessTree.destroyTreeForcibly(listener);

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, tree, reported::add,
        TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      boolean exited = listener.waitFor(10, TimeUnit.SECONDS);

      assertThat(exited)
          .isTrue();
      awaitReports(reported, 2);
    }

    assertThat(reported.getFirst())
        .contains("(wildcard address \"*\")");
    assertThat(reported.get(1))
        .contains("last user of this socket was pid " + child);
    assertThat(reported.getLast())
        .contains("nothing listens outside loopback");
    assertThat(goneWithin(child))
        .isTrue();
  }

  @Test
  void listenerThatLeftTheTreeIsNoDescendantButTheGuardStillSeesItAndSaysItStillListens() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/usr/bin/perl", "-MIO::Socket::INET", "-MPOSIX", "-e",
        LEAVE_THE_TREE + LISTEN_AND_NAME_ITSELF, "0.0.0.0", String.valueOf(port)));
    long left = pidIn(firstLineOf(listener));
    leftTheTree = left;
    assertThat(listener.descendants()
        .map(ProcessHandle::pid)
        .toList())
        .doesNotContain(left);
    assertThat(ProcessHandle.of(left)
        .flatMap(ProcessHandle::parent)
        .map(ProcessHandle::pid))
        .contains(1L);
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      boolean exited = listener.waitFor(10, TimeUnit.SECONDS);

      assertThat(exited)
          .isTrue();
      awaitReports(reported, 3);
    }

    assertThat(reported.get(1))
        .contains("last user of this socket was pid " + left);
    assertThat(reported.getLast())
        .contains("still listens, outside the process tree and left running", "Listening outside loopback: (wildcard address \"*\")");
    assertThat(ProcessHandle.of(left)
        .filter(ProcessHandle::isAlive))
        .isPresent();
  }

  @Test
  void listenerLeftBehindByProcessThatExitedIsStillReported() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/usr/bin/perl", "-MIO::Socket::INET", "-MPOSIX", "-e",
        LEAVE_THE_TREE_AND_EXIT + LISTEN_AND_NAME_ITSELF, "0.0.0.0", String.valueOf(port)));
    long left = pidIn(firstLineOf(listener));
    leftTheTree = left;
    assertThat(listener.waitFor(10, TimeUnit.SECONDS))
        .isTrue();
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      awaitReports(reported, 2);
    }

    assertThat(reported.get(1))
        .contains("last user of this socket was pid " + left);
  }

  @Test
  void processOutsideTheSandboxHoldingThePortOnTheWildcardCostsThePayloadAndStaysRunning() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    Process payload = TestProcesses.start(List.of("/bin/sleep", "30"));
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, port, payload::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      boolean exited = payload.waitFor(10, TimeUnit.SECONDS);

      assertThat(exited)
          .isTrue();
      assertThat(listener.isAlive())
          .isTrue();
      awaitReports(reported, 3);
    } finally {
      payload.destroyForcibly();
    }

    assertThat(reported.get(1))
        .contains("last user of this socket was pid " + listener.pid());
    assertThat(reported.getLast())
        .contains("still listens, outside the process tree and left running");
  }

  @Test
  void listenerOfAnotherUserCostsThePayloadTooBecauseTheVerdictReadsNoUser(@TempDir Path scratch) throws Exception {
    int port = 47999;
    Process payload = TestProcesses.start(List.of("/bin/sleep", "30"));
    listener = payload;
    Path netstat = fakeNetstat(scratch, HEADER + "echo 'tcp4 0 0 *." + port + " *.* LISTEN'\n");

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, port, payload::destroyForcibly,
        message -> {}, new NetstatPortListeners(netstat, SHORT_QUERY.multipliedBy(10)), SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(payload.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    }
  }

  @Test
  void wildcardListenerThatClosedBetweenPollsLeavingOnlyItsConnectionIsNotSeen(@TempDir Path scratch) throws Exception {
    int port = 47999;
    listener = TestProcesses.start(List.of("/bin/sleep", "30"));
    Path netstat = fakeNetstat(scratch, HEADER + "echo 'tcp4 0 0 192.168.0.103." + port + " 192.168.0.9.51000 ESTABLISHED'\n");
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(netstat, SHORT_QUERY.multipliedBy(10)), SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(1, TimeUnit.SECONDS))
          .isFalse();
    }

    assertThat(reported)
        .isEmpty();
  }

  @Test
  void guardStopsAfterTheViolationEvenWhenItsActionLeavesTheProcessRunning() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {}, reported::add,
        TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      awaitReports(reported, 2);
      Thread.sleep(DEFAULTS.bindGuardPollInterval()
          .multipliedBy(4)
          .toMillis());
    }

    assertThat(reported)
        .hasSize(3);
  }

  @Test
  void consumerThatBlocksOnTheViolationReportDoesNotDelayTheDestroy() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    CountDownLatch release = new CountDownLatch(1);

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        message -> {
          try {
            release.await();
          } catch (InterruptedException _) {
            Thread.currentThread()
                .interrupt();
          }
        }, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      release.countDown();
    }
  }

  @Test
  void consumerThatBlocksDoesNotBlindTheGuardToWildcardAskedAfterIt() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch release = new CountDownLatch(1);
    AtomicInteger asked = new AtomicInteger();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      try {
        release.await();
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
    }, askedPort -> {
      if (asked.incrementAndGet() == 1) {
        throw new IOException("the first query failed");
      }
      return List.of(new PortListener("*"));
    }, SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      release.countDown();
    }
  }

  @Test
  void composingTheReportCannotHoldTheDestroyBeyondItsShortWait() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch release = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    PortListeners stuckOnTheReport = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return List.of(new PortListener("*"));
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
        release.await();
        return List.of();
      }
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, stuckOnTheReport, SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 2);
    } finally {
      release.countDown();
    }

    assertThat(reported.get(1))
        .contains("last user of this socket was not read in time");
  }

  @Test
  void failingReportQueryStillCostsTheProcessAndSaysSo() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    PortListeners failingOnTheReport = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return List.of(new PortListener("*"));
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws IOException {
        throw new IOException("the report query failed");
      }
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, failingOnTheReport, SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 2);
    }

    assertThat(reported.get(1))
        .contains("could not be read", "the report query failed");
  }

  @Test
  void loopbackListenerLeftAfterTheDestroyIsNotReportedAsStillListeningOutsideIt() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger asked = new AtomicInteger();
    List<String> reported = new CopyOnWriteArrayList<>();
    PortListeners wildcardThenLoopback = askedPort -> asked.incrementAndGet() == 1
        ? List.of(new PortListener("*"))
        : List.of(new PortListener("127.0.0.1"));

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, wildcardThenLoopback, SHORT_POLL, Duration.ofSeconds(30))) {
      awaitReports(reported, 2);
    }

    assertThat(reported.getLast())
        .contains("nothing listens outside loopback");
  }

  @Test
  void answerArrivingAfterTheCloseReturnedNeitherDestroysNorReports() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch asking = new CountDownLatch(1);
    CountDownLatch closed = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicInteger actions = new AtomicInteger();

    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, actions::incrementAndGet, reported::add,
        askedPort -> {
          asking.countDown();
          boolean interrupted = false;
          while (closed.getCount() > 0) {
            try {
              closed.await();
            } catch (InterruptedException _) {
              interrupted = true;
            }
          }
          if (interrupted) {
            Thread.currentThread()
                .interrupt();
          }
          return List.of(new PortListener("*"));
        }, SHORT_POLL, Duration.ofSeconds(30));
    assertThat(asking.await(5, TimeUnit.SECONDS))
        .isTrue();
    guard.close();
    closed.countDown();
    Thread.sleep(300);

    assertThat(actions)
        .hasValue(0);
    assertThat(reported)
        .isEmpty();
  }

  @Test
  void netstatThatCannotStartIsReportedAndAfterTheBoundTheTreeIsDestroyedNamingTheGuard(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    long started = System.nanoTime();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(scratch.resolve("no-such-netstat"), DEFAULTS.bindGuardQueryTimeout()),
        DEFAULTS)) {
      assertThat(listener.waitFor(30, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 2);
    }

    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isGreaterThanOrEqualTo(Duration.ofSeconds(15))
        .isLessThan(Duration.ofMillis(17500));
    assertThat(reported.getFirst())
        .contains("control-plane bind guard", "no answer from netstat", "no-such-netstat");
    assertThat(reported.getLast())
        .contains("control-plane bind guard", "Destroying the process tree of pid=" + listener.pid());
  }

  @Test
  void netstatThatDoesNotAnswerIsDestroyedReportedAndAfterTheBoundTheTreeIsDestroyed(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path netstat = fakeNetstat(scratch, "/bin/sleep 1\nexec /bin/sleep 60\n");
    List<String> reported = new CopyOnWriteArrayList<>();
    Set<ProcessHandle> queries = ConcurrentHashMap.newKeySet();
    Set<ProcessHandle> before = ProcessHandle.current()
        .children()
        .collect(Collectors.toSet());

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(netstat, SHORT_QUERY), SHORT_POLL, Duration.ofSeconds(2))) {
      while (listener.isAlive()) {
        ProcessHandle.current()
            .children()
            .filter(child -> !before.contains(child))
            .forEach(queries::add);
        Thread.sleep(10);
      }
      awaitReports(reported, 2);
    }

    assertThat(reported.getFirst())
        .contains("no answer from netstat", "did not answer within");
    assertThat(queries)
        .hasSizeGreaterThan(1)
        .allSatisfy(query -> assertThat(goneWithin(query.pid()))
            .isTrue());
  }

  @Test
  void netstatThatHangsUnderTheRealTimeoutsCostsTheTreeInsideTheStatedTime(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path netstat = fakeNetstat(scratch, "exec /bin/sleep 60\n");
    List<String> reported = new CopyOnWriteArrayList<>();
    long started = System.nanoTime();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(netstat, DEFAULTS.bindGuardQueryTimeout()),
        DEFAULTS)) {
      assertThat(listener.waitFor(30, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 2);
    }

    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isGreaterThanOrEqualTo(Duration.ofSeconds(18))
        .isLessThan(Duration.ofSeconds(25));
  }

  @Test
  void closingWithNoViolationEndsTheThreadThatDeliversReports() throws Exception {
    final List<LiveThread> before = WardenThreads.live();
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {},
        _ -> List.of(), SHORT_POLL, Duration.ofSeconds(30));
    List<String> deliverers = WardenThreads.since(before)
        .stream()
        .filter("warden-session-diagnostics"::equals)
        .toList();

    guard.close();

    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (WardenThreads.since(before)
        .contains("warden-session-diagnostics") && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    assertThat(deliverers)
        .isNotEmpty();
    assertThat(WardenThreads.since(before))
        .doesNotContain("warden-session-diagnostics");
  }

  @Test
  void violationJudgedWhileTheCloseRunsIsNeverActedOnWithoutItsReport() throws Exception {
    int rounds = 20;
    List<String> lost = new ArrayList<>();
    for (int round = 0; round < rounds; round++) {
      Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
      CountDownLatch asked = new CountDownLatch(1);
      CountDownLatch release = new CountDownLatch(1);
      List<String> reported = new CopyOnWriteArrayList<>();
      AtomicInteger actions = new AtomicInteger();
      PortListeners heldOnTheReport = new PortListeners() {
        @Override
        public List<PortListener> listeningOn(int askedPort) {
          return List.of(new PortListener("*"));
        }

        @Override
        public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
          asked.countDown();
          release.await();
          return List.of();
        }
      };
      SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, 9, actions::incrementAndGet, reported::add,
          heldOnTheReport, Duration.ofMillis(20), Duration.ofSeconds(30));
      assertThat(asked.await(5, TimeUnit.SECONDS))
          .isTrue();
      guard.close();
      final int actedByTheClose = actions.get();
      final List<String> reportedByTheClose = List.copyOf(reported);
      release.countDown();
      Thread.sleep(300);
      payload.destroyForcibly();
      if (actions.get() != actedByTheClose || reported.size() != reportedByTheClose.size()
          || actedByTheClose > 0 && reportedByTheClose.stream()
          .noneMatch(line -> line.contains("non-loopback"))) {
        lost.add("round " + round + " acted=" + actedByTheClose + "/" + actions.get() + " reported=" + reportedByTheClose + "/" + reported);
      }
    }

    assertThat(lost)
        .isEmpty();
  }

  @Test
  void violationWhoseReportQueryTakesAsLongAsRealOneRacingTheClose() throws Exception {
    int rounds = 30;
    Random random = new Random(16);
    List<String> lost = new ArrayList<>();
    for (int round = 0; round < rounds; round++) {
      Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
      CountDownLatch answered = new CountDownLatch(1);
      List<String> reported = new CopyOnWriteArrayList<>();
      AtomicInteger actions = new AtomicInteger();
      PortListeners realisticReport = new PortListeners() {
        @Override
        public List<PortListener> listeningOn(int askedPort) {
          answered.countDown();
          return List.of(new PortListener("*"));
        }

        @Override
        public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
          Thread.sleep(25);
          return List.of(1L);
        }
      };
      SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, 9, actions::incrementAndGet, reported::add,
          realisticReport, Duration.ofMillis(20), Duration.ofSeconds(30));
      assertThat(answered.await(5, TimeUnit.SECONDS))
          .isTrue();
      Thread.sleep(random.nextInt(30));
      guard.close();
      final int actedByTheClose = actions.get();
      final List<String> reportedByTheClose = List.copyOf(reported);
      Thread.sleep(300);
      payload.destroyForcibly();
      if (actions.get() != actedByTheClose || reported.size() != reportedByTheClose.size()
          || actedByTheClose > 0 && reportedByTheClose.stream()
          .noneMatch(line -> line.contains("non-loopback"))) {
        lost.add("round " + round + " acted=" + actedByTheClose + "/" + actions.get() + " reported=" + reportedByTheClose + "/" + reported);
      }
    }

    assertThat(lost)
        .isEmpty();
  }

  @Test
  void reportsWaitingWhenCloseReturnsAreDeliveredAfterItAndNoneIsProducedAfterIt() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch blocked = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    final AtomicLong closedAt = new AtomicLong(Long.MAX_VALUE);
    List<Long> deliveredAt = new CopyOnWriteArrayList<>();
    AtomicInteger asked = new AtomicInteger();
    PortListeners flapping = askedPort -> {
      if (asked.incrementAndGet() % 2 == 1) {
        throw new IOException("the query failed for now");
      }
      return List.of();
    };
    List<Thread> guardThreads = new CopyOnWriteArrayList<>();
    GuardActs recorded = (name, body) -> {
      Thread thread = SandboxThreads.namedDaemonThread(name, body);
      guardThreads.add(thread);
      return thread;
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      deliveredAt.add(System.nanoTime());
      blocked.countDown();
      awaitQuietly(release);
    }, flapping, SandboxTimeouts.defaults()
        .withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardBlindLimit(Duration.ofSeconds(30)), new GuardSeams(GuardClock.SYSTEM, recorded));
    assertThat(blocked.await(5, TimeUnit.SECONDS))
        .isTrue();
    awaitAtLeast(asked, 3);

    guard.close();
    closedAt.set(System.nanoTime());
    final int askedByTheClose = asked.get();
    release.countDown();
    awaitAtLeast(deliveredAt, askedByTheClose);
    for (Thread thread : guardThreads) {
      thread.join(Duration.ofSeconds(10));
    }

    assertThat(guardThreads)
        .isNotEmpty()
        .noneMatch(Thread::isAlive);
    assertThat(deliveredAt.getFirst())
        .isLessThan(closedAt.get());
    assertThat(deliveredAt)
        .anyMatch(at -> at > closedAt.get());
    assertThat(deliveredAt)
        .hasSize(askedByTheClose);
    assertThat(asked)
        .hasValue(askedByTheClose);
  }

  @Test
  void noQueryRunsAndNoReportArrivesAfterCloseReturned() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<Long> askedAt = new CopyOnWriteArrayList<>();
    List<String> reported = new CopyOnWriteArrayList<>();
    List<Long> deliveredAt = new CopyOnWriteArrayList<>();
    CountDownLatch destroyed = new CountDownLatch(1);
    PortListeners wildcard = askedPort -> {
      askedAt.add(System.nanoTime());
      return List.of(new PortListener("*"));
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, message -> {
      reported.add(message);
      deliveredAt.add(System.nanoTime());
    }, wildcard, SHORT_POLL, Duration.ofSeconds(30));
    assertThat(destroyed.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    long closeReturned = System.nanoTime();
    Thread.sleep(1000);

    assertThat(askedAt)
        .hasSize(2)
        .allSatisfy(at -> assertThat(at)
            .isLessThan(closeReturned));
    assertThat(deliveredAt)
        .hasSize(3)
        .allSatisfy(at -> assertThat(at)
            .isLessThan(closeReturned));
    assertThat(reported.getLast())
        .contains("after the destroy");
  }

  @Test
  void thirdQueryRunsTheStatedWaitAfterTheDestroy() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<Long> askedAt = new CopyOnWriteArrayList<>();
    AtomicLong destroyedAt = new AtomicLong();
    PortListeners wildcard = askedPort -> {
      askedAt.add(System.nanoTime());
      return List.of(new PortListener("*"));
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, message -> {}, wildcard, SHORT_POLL, Duration.ofSeconds(30))) {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
      while (askedAt.size() < 2 && System.nanoTime() < deadline) {
        Thread.sleep(5);
      }
    }

    assertThat(askedAt)
        .hasSize(2);
    assertThat(Duration.ofNanos(askedAt.getLast() - destroyedAt.get()))
        .isGreaterThanOrEqualTo(DEFAULTS.bindGuardStillListeningWait())
        .isLessThan(DEFAULTS.bindGuardStillListeningWait()
            .plusMillis(500));
  }

  @Test
  void closeRightAfterTheDestroyWaitsForTheThirdReportNoLongerThanItsStatedBound(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path answered = scratch.resolve("answered");
    Path netstat = fakeNetstat(scratch, "[ \"$1\" = -anv ] && { " + HEADER.strip() + "; exit 0; }\n"
        + "if [ ! -e " + answered + " ]; then : > " + answered + "; " + HEADER.strip() + "; echo 'tcp4 0 0 *." + port
        + " *.* LISTEN'; exit 0; fi\n"
        + "( exec 1>&-; exec /bin/sleep 8 ) &\nexit 0\n");
    List<String> reported = new CopyOnWriteArrayList<>();
    CountDownLatch destroyed = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, reported::add, new NetstatPortListeners(netstat, DEFAULTS.bindGuardQueryTimeout()), SHORT_POLL,
        Duration.ofSeconds(30));
    assertThat(destroyed.await(10, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    guard.close();

    assertThat(Duration.ofNanos(System.nanoTime() - closing))
        .isGreaterThanOrEqualTo(DEFAULTS.bindGuardQueryTimeout())
        .isLessThan(DEFAULTS.effectiveBindGuardCloseWait()
            .plusMillis(300));
    assertThat(reported.getLast())
        .contains("after the destroy could not be read", "exited with its output still held open");
  }

  @Test
  void queryAskedUnderFixedDeadlineEndsAtThatDeadlineWhateverItsTimeout(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, HEADER + "( exec 1>&-; exec /bin/sleep 8 ) &\nexit 0\n");
    NetstatPortListeners query = new NetstatPortListeners(netstat, Duration.ofSeconds(5));
    long asked = System.nanoTime();

    Throwable thrown = catchThrowable(() -> ScopedValue.where(QueryDeadline.FIXED, asked + Duration.ofMillis(400)
            .toNanos())
        .call(() -> query.listeningOn(9)));

    assertThat(thrown)
        .isInstanceOf(IOException.class);
    assertThat(Duration.ofNanos(System.nanoTime() - asked))
        .isLessThan(Duration.ofMillis(1400));
  }

  @Test
  void queryWhoseChildHoldsStderrPastTheExitEndsInsideItsTimeout(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, HEADER + "( exec 1>&-; exec /bin/sleep 8 ) &\n/bin/sleep 0.8\nexit 0\n");
    NetstatPortListeners query = new NetstatPortListeners(netstat, Duration.ofSeconds(1));
    long started = System.nanoTime();

    Throwable thrown = catchThrowable(() -> query.listeningOn(9));

    assertThat(thrown)
        .isInstanceOf(IOException.class);
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(Duration.ofMillis(1300));
  }

  @Test
  void reportOfferedBeforeTheCloseReachesSlowConsumerBeforeTheCloseReturns() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch askedAgainAfterTheReport = new CountDownLatch(2);
    List<String> delivered = new CopyOnWriteArrayList<>();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      delivered.add(message);
    }, askedPort -> {
      askedAgainAfterTheReport.countDown();
      throw new IOException("the query failed");
    }, SHORT_POLL, Duration.ofSeconds(30));
    assertThat(askedAgainAfterTheReport.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();

    assertThat(delivered)
        .singleElement()
        .asString()
        .contains("has no answer from netstat");
  }

  @Test
  void closeWithConsumerBlockedWaitsTheStatedDeliveryTimeAndNoLonger() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch blocked = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      blocked.countDown();
      awaitQuietly(release);
    }, askedPort -> {
      throw new IOException("the query failed");
    }, SHORT_POLL, Duration.ofSeconds(30));
    assertThat(blocked.await(5, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    try {
      guard.close();
    } finally {
      release.countDown();
    }

    assertThat(Duration.ofNanos(System.nanoTime() - closing))
        .isGreaterThanOrEqualTo(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE)
        .isLessThan(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE.plusMillis(400));
  }

  @Test
  void closeWithConsumerBlockedThroughTheActReturnsWithinTheCloseWaitPlusTheTimerMargin(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path answered = scratch.resolve("answered");
    Path netstat = fakeNetstat(scratch, "[ \"$1\" = -anv ] && { " + HEADER.strip() + "; exit 0; }\n"
        + "if [ ! -e " + answered + " ]; then : > " + answered + "; " + HEADER.strip() + "; echo 'tcp4 0 0 *." + port
        + " *.* LISTEN'; exit 0; fi\n" + HEADER.strip() + "\nexit 0\n");
    SandboxTimeouts timeouts = DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardCloseWait(Duration.ofSeconds(1));
    CountDownLatch blocked = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      blocked.countDown();
      awaitQuietly(release);
    }, new NetstatPortListeners(netstat, timeouts.bindGuardQueryTimeout()), timeouts);
    assertThat(blocked.await(10, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    try {
      guard.close();
    } finally {
      release.countDown();
    }

    assertThat(LateWake.ofTheDeliveryWait(closing, timeouts.effectiveBindGuardCloseWait()))
        .matches(LateWake::withinTheTimerMargin);
  }

  @Test
  void secondCloseReturnsOnlyOnceTheOwedDestroyOfTheFirstHasHappened() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    AtomicLong destroyedAt = new AtomicLong();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      spin(Duration.ofMillis(150));
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, message -> {}, heldOnTheLastUsers(judged, release), DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardLastUserWait(Duration.ofSeconds(5))
        .withBindGuardCloseWait(Duration.ofMillis(20)));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();
    Thread first = Thread.ofPlatform()
        .start(guard::close);
    Thread.sleep(30);

    guard.close();
    long secondReturned = System.nanoTime();
    first.join(Duration.ofSeconds(5));
    release.countDown();

    assertThat(destroyedAt.get())
        .isPositive()
        .isLessThan(secondReturned);
  }

  @Test
  void closeThatDoesTheOwedDestroyItselfWaitsForAllOfItAndAtMostTheCloseWaitPlusTheTimerMarginBesides() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    AtomicLong destroyedAt = new AtomicLong();
    Duration destroyTakes = Duration.ofMillis(600);
    Duration closeWait = Duration.ofMillis(50);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      spin(destroyTakes);
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, message -> {}, heldOnTheLastUsers(judged, release), DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardLastUserWait(Duration.ofSeconds(5))
        .withBindGuardCloseWait(closeWait));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    guard.close();
    long returned = System.nanoTime();
    release.countDown();

    assertThat(destroyedAt.get())
        .isBetween(closing, returned);
    assertThat(Duration.ofNanos(returned - closing))
        .isGreaterThanOrEqualTo(destroyTakes)
        .isLessThan(destroyTakes.plus(closeWait)
            .plus(LateWake.TIMER_MARGIN));
  }

  @Test
  void closeDuringTheGuardsOwnDestroyWaitsForAllOfItAndAtMostTheCloseWaitPlusTheTimerMarginBesides() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch destroying = new CountDownLatch(1);
    AtomicInteger asked = new AtomicInteger();
    AtomicLong destroyedAt = new AtomicLong();
    Duration destroyTakes = Duration.ofMillis(600);
    Duration closeWait = Duration.ofMillis(50);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      destroying.countDown();
      spin(destroyTakes);
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, message -> {}, askedPort -> asked.incrementAndGet() == 1 ? List.of(new PortListener("*")) : List.of(),
        DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
            .withBindGuardLastUserWait(Duration.ofMillis(1))
            .withBindGuardCloseWait(closeWait));
    assertThat(destroying.await(5, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    guard.close();
    long returned = System.nanoTime();

    assertThat(destroyedAt.get())
        .isBetween(closing, returned);
    assertThat(Duration.ofNanos(returned - closing))
        .isLessThan(destroyTakes.plus(closeWait)
            .plus(LateWake.TIMER_MARGIN));
  }

  @Test
  void closeThatActedOnNothingNeverWaitsPastShortCloseWaitForBlockedConsumer() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch blocked = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    long frozenAt = System.nanoTime();
    List<Long> waitedPastFrozenNanos = new CopyOnWriteArrayList<>();
    GuardClock frozen = new GuardClock() {
      @Override
      public long nanoTime() {
        return frozenAt;
      }

      @Override
      public Duration left(long deadlineNanos) {
        waitedPastFrozenNanos.add(deadlineNanos - frozenAt);
        return Duration.ZERO;
      }
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      blocked.countDown();
      awaitQuietly(release);
    }, askedPort -> {
      throw new IOException("the query failed");
    }, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardCloseWait(Duration.ofMillis(1)), new GuardSeams(frozen, GuardActs.SYSTEM));
    assertThat(blocked.await(5, TimeUnit.SECONDS))
        .isTrue();

    try {
      guard.close();
    } finally {
      release.countDown();
    }

    assertThat(waitedPastFrozenNanos)
        .isNotEmpty()
        .allMatch(waited -> waited <= Duration.ofMillis(1)
            .toNanos());
  }

  @Test
  void closeThrowsTheFailureOfTheDestroyItDidItself() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    IllegalStateException failure = new IllegalStateException("the destroy failed");
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      throw failure;
    }, message -> {}, heldOnTheLastUsers(judged, release), DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardLastUserWait(Duration.ofSeconds(5)));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();

    Throwable thrown = catchThrowable(guard::close);
    release.countDown();

    assertThat(thrown)
        .isSameAs(failure);
  }

  @Test
  void callerSetCloseWaitIsTimedFromTheClosesStart() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch consumerMayReturn = new CountDownLatch(1);
    Duration closeWait = Duration.ofSeconds(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> spin(Duration.ofMillis(600)),
        message -> awaitQuietly(consumerMayReturn), heldOnTheLastUsers(judged, release), DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
            .withBindGuardLastUserWait(Duration.ofSeconds(5))
            .withBindGuardCloseWait(closeWait));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    try {
      guard.close();
    } finally {
      release.countDown();
      consumerMayReturn.countDown();
    }

    assertThat(Duration.ofNanos(System.nanoTime() - closing))
        .isGreaterThanOrEqualTo(closeWait.minus(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE))
        .isLessThan(closeWait.plus(LateWake.TIMER_MARGIN));
  }

  @Test
  void actJoiningTheClosesDestroyReadsTheThirdQuerysDeadlineTheDestroyFixed() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch clockMayAnswer = new CountDownLatch(1);
    AtomicReference<Thread> destroying = new AtomicReference<>();
    AtomicBoolean held = new AtomicBoolean();
    List<Long> fixedDeadlines = new CopyOnWriteArrayList<>();
    PortListeners holding = heldOnTheLastUsers(judged, release);
    PortListeners recording = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) throws IOException, InterruptedException {
        if (QueryDeadline.FIXED.isBound()) {
          fixedDeadlines.add(QueryDeadline.FIXED.get());
        }
        return holding.listeningOn(askedPort);
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws IOException, InterruptedException {
        return holding.lastUsersOf(askedPort);
      }
    };
    GuardClock holdingTheDestroysReading = () -> {
      if (Thread.currentThread() == destroying.get() && held.compareAndSet(false, true)) {
        awaitQuietly(clockMayAnswer);
      }
      return System.nanoTime();
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> destroying.set(Thread.currentThread()),
        message -> {}, recording, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
            .withBindGuardLastUserWait(Duration.ofSeconds(5)), new GuardSeams(holdingTheDestroysReading, GuardActs.SYSTEM));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();
    final long closing = System.nanoTime();
    final Thread close = Thread.ofPlatform()
        .start(guard::close);
    SandboxedPayloadRows.pause(Duration.ofMillis(500));
    final List<Long> askedWhileTheReadingWasHeld = List.copyOf(fixedDeadlines);
    clockMayAnswer.countDown();
    release.countDown();
    close.join(Duration.ofSeconds(10));

    assertThat(askedWhileTheReadingWasHeld)
        .isEmpty();
    assertThat(fixedDeadlines)
        .isNotEmpty()
        .allMatch(deadline -> deadline - closing > DEFAULTS.bindGuardStillListeningWait()
            .toNanos());
  }

  @Test
  void lastUserQueryThatCannotStartStillLeavesTheCloseItsHandOver() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch refused = new CountDownLatch(1);
    GuardActs refusingTheQueryThread = (name, body) -> name.endsWith("-last-user") ? new Thread(body) {
      @Override
      public synchronized void start() {
        refused.countDown();
        throw new IllegalStateException("no thread for the last-user query");
      }
    } : GuardActs.SYSTEM.thread(name, body);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, listener::destroyForcibly, message -> {},
        askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, refusingTheQueryThread));
    try {
      assertThat(refused.await(5, TimeUnit.SECONDS))
          .isTrue();
      AtomicReference<Throwable> thrown = new AtomicReference<>();

      Thread close = Thread.ofPlatform()
          .daemon()
          .start(() -> thrown.set(catchThrowable(guard::close)));

      assertThat(close.join(Duration.ofSeconds(5)))
          .isTrue();
      assertThat(thrown.get())
          .isNull();
    } finally {
      closeWithin(guard);
    }
  }

  @Test
  void reportThreadThatCannotStartStillLeavesTheCloseItsHandOver() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch refused = new CountDownLatch(1);
    GuardActs refusingTheReportThread = (name, body) -> name.endsWith("-after") ? new Thread(body) {
      @Override
      public synchronized void start() {
        refused.countDown();
        throw new IllegalStateException("no thread for the report after the destroy");
      }
    } : GuardActs.SYSTEM.thread(name, body);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, listener::destroyForcibly, message -> {},
        askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, refusingTheReportThread));
    assertThat(refused.await(5, TimeUnit.SECONDS))
        .isTrue();

    Thread close = Thread.ofPlatform()
        .daemon()
        .start(guard::close);

    assertThat(close.join(Duration.ofSeconds(5)))
        .isTrue();
  }

  @Test
  void lastUserQueryStartRefusedWithTheNativeThreadErrorStillDestroysOnceAtOnceStopsAskingAndSaysWhy() throws Exception {
    OutOfMemoryError refusal = new OutOfMemoryError("unable to create native thread: possibly out of memory");

    destroysOnceAtOnceStopsAskingAndSaysWhy(refusal, false);
  }

  @Test
  void lastUserQueryStartRefusedWithAnExceptionStillDestroysOnceAtOnceStopsAskingAndSaysWhy() throws Exception {
    IllegalStateException refusal = new IllegalStateException("no thread for the last-user query");

    destroysOnceAtOnceStopsAskingAndSaysWhy(refusal, false);
  }

  @Test
  void lastUserQueryThreadThatCannotBeBuiltStillDestroysOnceAtOnceStopsAskingAndSaysWhy() throws Exception {
    IllegalStateException refusal = new IllegalStateException("no thread object for the last-user query");

    destroysOnceAtOnceStopsAskingAndSaysWhy(refusal, true);
  }

  private void destroysOnceAtOnceStopsAskingAndSaysWhy(Throwable refusal, boolean atTheBuild) throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch refused = new CountDownLatch(1);
    AtomicLong refusedAt = new AtomicLong();
    AtomicLong destroyedAt = new AtomicLong();
    AtomicInteger destroys = new AtomicInteger();
    AtomicInteger asks = new AtomicInteger();
    List<String> reported = new CopyOnWriteArrayList<>();
    final SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      destroyedAt.compareAndSet(0, System.nanoTime());
      destroys.incrementAndGet();
    }, reported::add, askedPort -> {
      asks.incrementAndGet();
      return List.of(new PortListener("*"));
    }, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardLastUserWait(Duration.ofSeconds(10)),
        new GuardSeams(GuardClock.SYSTEM, refusingTheLastUserQuery(refusal, atTheBuild, refused, refusedAt)));
    try {
      assertThat(refused.await(5, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 3);
      final int asked = asks.get();
      SandboxedPayloadRows.pause(SHORT_POLL.multipliedBy(6));
      List<String> beforeTheClose = List.copyOf(reported);

      Throwable thrown = catchThrowable(guard::close);

      assertThat(thrown)
          .isNull();
      assertThat(destroys.get())
          .isEqualTo(1);
      assertThat(Duration.ofNanos(destroyedAt.get() - refusedAt.get()))
          .isLessThan(Duration.ofSeconds(2));
      assertThat(asks.get())
          .isEqualTo(asked);
      assertThat(beforeTheClose)
          .anyMatch(report -> report.contains("acted on port 9") && report.contains("could not be asked")
              && report.contains(refusal.getMessage()));
      assertThat(beforeTheClose)
          .anyMatch(report -> report.contains("after the destroy"));
    } finally {
      closeWithin(guard);
    }
  }

  @Test
  void actReportOfAnActWhoseFirstLastUserQueryCouldNotStartReachesTheConsumerBeforeTheClose() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger starts = new AtomicInteger();
    List<String> reported = new CopyOnWriteArrayList<>();
    CountDownLatch destroyed = new CountDownLatch(1);
    GuardActs refusingTheFirst = (name, body) -> name.endsWith("-last-user") ? new Thread(body) {
      @Override
      public synchronized void start() {
        if (starts.incrementAndGet() == 1) {
          throw new IllegalStateException("no thread for the last-user query");
        }
        super.start();
      }
    } : GuardActs.SYSTEM.thread(name, body);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, destroyed::countDown, reported::add,
        askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, refusingTheFirst));
    try {
      assertThat(destroyed.await(5, TimeUnit.SECONDS))
          .isTrue();
      SandboxedPayloadRows.pause(Duration.ofMillis(1500));
      List<String> beforeTheClose = List.copyOf(reported);

      catchThrowable(guard::close);

      assertThat(beforeTheClose)
          .anyMatch(report -> report.contains("is bound to a non-loopback address"));
    } finally {
      closeWithin(guard);
    }
  }

  @Test
  void closeAfterAnActWhoseLastUserQueryCouldNotStartProducesNoReportAfterItReturned() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicBoolean closeReturned = new AtomicBoolean();
    List<String> afterTheClose = new CopyOnWriteArrayList<>();
    List<String> all = new CopyOnWriteArrayList<>();
    CountDownLatch destroyed = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, destroyed::countDown, message -> {
      all.add(message);
      if (closeReturned.get()) {
        afterTheClose.add(message);
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(400));
    }, askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, refusingTheLastUserQuery(new IllegalStateException("no thread for the last-user query"), false,
            new CountDownLatch(1), new AtomicLong())));
    try {
      assertThat(destroyed.await(3, TimeUnit.SECONDS))
          .isTrue();

      Thread close = Thread.ofPlatform()
          .daemon()
          .start(() -> {
            catchThrowable(guard::close);
            closeReturned.set(true);
          });
      assertThat(close.join(Duration.ofSeconds(5)))
          .isTrue();
      SandboxedPayloadRows.pause(Duration.ofSeconds(2));

      assertThat(all)
          .hasSize(3)
          .endsWith(afterTheClose.toArray(String[]::new));
    } finally {
      closeWithin(guard);
    }
  }

  @Test
  void lastUserQueryThatCouldNotStartReachesTheUncaughtHandlerOnce() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    CountDownLatch destroyed = new CountDownLatch(1);
    IllegalStateException refusal = new IllegalStateException("no thread for the last-user query");
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, destroyed::countDown, message -> {},
        askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, refusingTheLastUserQuery(refusal, false, new CountDownLatch(1), new AtomicLong())))) {
      assertThat(destroyed.await(3, TimeUnit.SECONDS))
          .isTrue();
      SandboxedPayloadRows.pause(Duration.ofMillis(500));
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(uncaught)
        .containsExactly(refusal);
  }

  @Test
  void closeThatComesBeforeTheReportOfAnActWhoseLastUserQueryCouldNotStartKeepsItsSentence() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch destroyCalled = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    CountDownLatch refused = new CountDownLatch(1);
    GuardActs refusing = refusingTheLastUserQuery(new IllegalStateException("no thread for the last-user query"), false, refused,
        new AtomicLong());
    GuardActs heldUntilTheDestroy = new GuardActs() {
      @Override
      public Thread thread(String name, Runnable body) {
        return refusing.thread(name, body);
      }

      @Override
      public void acted() {
        awaitQuietly(destroyCalled, Duration.ofSeconds(3));
      }
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, destroyCalled::countDown, reported::add,
        askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, heldUntilTheDestroy));
    try {
      assertThat(refused.await(5, TimeUnit.SECONDS))
          .isTrue();

      catchThrowable(guard::close);

      assertThat(reported)
          .anyMatch(report -> report.contains("could not be asked"));
    } finally {
      closeWithin(guard);
    }
  }

  @Test
  void actedHookThatThrowsOnceStillDestroysTheTreeBeforeAnyClose() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch destroyed = new CountDownLatch(1);
    AtomicBoolean thrownOnce = new AtomicBoolean();
    GuardActs throwingOnce = new GuardActs() {
      @Override
      public Thread thread(String name, Runnable body) {
        return GuardActs.SYSTEM.thread(name, body);
      }

      @Override
      public void acted() {
        if (thrownOnce.compareAndSet(false, true)) {
          throw new IllegalStateException("the first act failed before its destroy");
        }
      }
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, destroyed::countDown, message -> {},
        askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(SHORT_POLL),
        new GuardSeams(GuardClock.SYSTEM, throwingOnce))) {
      assertThat(destroyed.await(3, TimeUnit.SECONDS))
          .isTrue();
    }
  }

  @Test
  void violationActWhoseActedHookAlwaysThrowsStillDestroysTheTreeOnceBeforeAnyClose() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));

    int destroys = destroysBeforeTheCloseWhenTheActedHookAlwaysThrows(askedPort -> List.of(new PortListener("*")),
        DEFAULTS.withBindGuardPollInterval(SHORT_POLL));

    assertThat(destroys)
        .isEqualTo(1);
  }

  @Test
  void blindActWhoseActedHookAlwaysThrowsStillDestroysTheTreeOnceBeforeAnyClose() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));

    int destroys = destroysBeforeTheCloseWhenTheActedHookAlwaysThrows(askedPort -> {
      throw new IOException("netstat failed");
    }, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardBlindLimit(Duration.ofMillis(1)));

    assertThat(destroys)
        .isEqualTo(1);
  }

  private int destroysBeforeTheCloseWhenTheActedHookAlwaysThrows(PortListeners listeners, SandboxTimeouts timeouts) {
    AtomicInteger destroys = new AtomicInteger();
    AtomicInteger acted = new AtomicInteger();
    GuardActs alwaysThrowing = new GuardActs() {
      @Override
      public Thread thread(String name, Runnable body) {
        return GuardActs.SYSTEM.thread(name, body);
      }

      @Override
      public void acted() {
        acted.incrementAndGet();
        throw new IllegalStateException("every act fails before its destroy");
      }
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, destroys::incrementAndGet, message -> {},
        listeners, timeouts, new GuardSeams(GuardClock.SYSTEM, alwaysThrowing));
    long deadline = System.nanoTime() + Duration.ofSeconds(3)
        .toNanos();
    while (acted.get() < 3 && destroys.get() == 0 && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
    }
    SandboxedPayloadRows.pause(SHORT_POLL.multipliedBy(4));
    int beforeTheClose = destroys.get();
    catchThrowable(guard::close);
    return beforeTheClose;
  }

  @Test
  void guardWhoseExecutorCannotStartItsThreadFailsItsStartAndEndsItsDrainer() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    IllegalStateException refusal = new IllegalStateException("no thread for the guard's polls");
    final List<LiveThread> before = WardenThreads.live();
    GuardActs refusingTheExecutor = (name, body) -> {
      if (name.equals("warden-sandbox-control-plane-bind-guard")) {
        throw refusal;
      }
      return GuardActs.SYSTEM.thread(name, body);
    };
    AtomicReference<SandboxControlPlaneBindGuard> started = new AtomicReference<>();

    Throwable thrown = catchThrowable(() -> started.set(SandboxControlPlaneBindGuard.start(listener, 9, () -> {}, message -> {},
        askedPort -> List.of(), DEFAULTS.withBindGuardPollInterval(SHORT_POLL), new GuardSeams(GuardClock.SYSTEM, refusingTheExecutor))));

    try {
      assertThat(thrown)
          .isSameAs(refusal);
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (WardenThreads.since(before)
          .contains("warden-session-diagnostics") && System.nanoTime() < deadline) {
        Thread.sleep(20);
      }
      assertThat(WardenThreads.since(before))
          .doesNotContain("warden-session-diagnostics");
    } finally {
      if (started.get() != null) {
        started.get()
            .close();
      }
    }
  }

  @Test
  void netstatReaderThreadThatCannotStartLeavesNoNetstatRunning(@TempDir Path scratch) throws Exception {
    Path pid = scratch.resolve("pid");
    Path netstat = fakeNetstat(scratch, "echo $$ > " + pid + ".tmp\n/bin/mv " + pid + ".tmp " + pid + "\nexec /bin/sleep 60\n");
    IllegalStateException refusal = new IllegalStateException("no thread for the netstat errors");
    GuardActs refusingTheErrorsReader = (name, body) -> name.endsWith("-errors") ? new Thread(body) {
      @Override
      public synchronized void start() {
        long deadline = System.nanoTime() + Duration.ofSeconds(5)
            .toNanos();
        while (!Files.exists(pid) && System.nanoTime() - deadline < 0) {
          SandboxedPayloadRows.pause(Duration.ofMillis(5));
        }
        throw refusal;
      }
    } : GuardActs.SYSTEM.thread(name, body);
    NetstatPortListeners query = new NetstatPortListeners(netstat, Duration.ofSeconds(3), refusingTheErrorsReader);

    Throwable thrown = catchThrowable(() -> query.listeningOn(9));

    assertThat(thrown)
        .isSameAs(refusal);
    long netstatPid = Long.parseLong(Files.readString(pid)
        .strip());
    try {
      assertThat(goneWithin(netstatPid))
          .isTrue();
    } finally {
      ProcessHandle.of(netstatPid)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
  }

  private static void closeWithin(SandboxControlPlaneBindGuard guard) throws InterruptedException {
    Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(guard::close))
        .join(Duration.ofSeconds(5));
  }

  private static GuardActs refusingTheLastUserQuery(Throwable refusal, boolean atTheBuild, CountDownLatch refused, AtomicLong refusedAt) {
    Runnable refuse = () -> {
      refusedAt.compareAndSet(0, System.nanoTime());
      refused.countDown();
      LaunchCleanup.throwIfPresent(refusal);
    };
    return (name, body) -> {
      if (!name.endsWith("-last-user")) {
        return GuardActs.SYSTEM.thread(name, body);
      }
      if (atTheBuild) {
        refuse.run();
      }
      return new Thread(body) {
        @Override
        public synchronized void start() {
          refuse.run();
        }
      };
    };
  }

  @Test
  void blindActWhoseDestroyThrowsStillLeavesTheCloseItsHandOver() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch destroyed = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      destroyed.countDown();
      throw new IllegalStateException("the destroy failed");
    }, message -> {}, askedPort -> {
      throw new IOException("netstat failed");
    }, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardBlindLimit(Duration.ofMillis(1)));
    assertThat(destroyed.await(5, TimeUnit.SECONDS))
        .isTrue();
    SandboxedPayloadRows.pause(Duration.ofMillis(300));

    Thread close = Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(guard::close));

    assertThat(close.join(Duration.ofSeconds(5)))
        .isTrue();
  }

  @Test
  void blindActThatCloseCameDuringLeavesTheDestroyToTheClose() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));

    String destroyedOn = destroyingThreadOfActThatCloseCameDuring(askedPort -> {
      throw new IOException("netstat failed");
    }, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardBlindLimit(Duration.ofMillis(1)));

    assertThat(destroyedOn)
        .isEqualTo("the closing thread");
  }

  @Test
  void violationActThatCloseCameDuringLeavesTheDestroyToTheClose() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));

    String destroyedOn = destroyingThreadOfActThatCloseCameDuring(askedPort -> List.of(new PortListener("*")),
        DEFAULTS.withBindGuardPollInterval(SHORT_POLL));

    assertThat(destroyedOn)
        .isEqualTo("the closing thread");
  }

  private String destroyingThreadOfActThatCloseCameDuring(PortListeners listeners, SandboxTimeouts timeouts) throws Exception {
    CountDownLatch acted = new CountDownLatch(1);
    CountDownLatch closeIn = new CountDownLatch(1);
    CountDownLatch destroyCalled = new CountDownLatch(1);
    AtomicReference<Thread> closing = new AtomicReference<>();
    AtomicReference<Thread> acting = new AtomicReference<>();
    AtomicReference<Thread> destroying = new AtomicReference<>();
    AtomicBoolean held = new AtomicBoolean();
    GuardActs waitingForTheClose = new GuardActs() {
      @Override
      public Thread thread(String name, Runnable body) {
        return GuardActs.SYSTEM.thread(name, body);
      }

      @Override
      public void acted() {
        acting.set(Thread.currentThread());
        acted.countDown();
        awaitQuietly(closeIn);
      }
    };
    GuardClock holdingTheClose = () -> {
      if (Thread.currentThread() == closing.get() && held.compareAndSet(false, true)) {
        closeIn.countDown();
        awaitQuietly(destroyCalled, Duration.ofMillis(500));
      }
      return System.nanoTime();
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, 9, () -> {
      destroying.set(Thread.currentThread());
      destroyCalled.countDown();
    }, message -> {}, listeners, timeouts, new GuardSeams(holdingTheClose, waitingForTheClose));
    assertThat(acted.await(5, TimeUnit.SECONDS))
        .isTrue();
    Thread close = Thread.ofPlatform()
        .daemon()
        .unstarted(guard::close);
    closing.set(close);

    close.start();
    close.join(Duration.ofSeconds(10));

    Thread destroyer = destroying.get();
    if (destroyer == close) {
      return "the closing thread";
    }
    return destroyer == acting.get() ? "the acting thread" : "another thread: " + destroyer;
  }

  @Test
  void secondCloseKeepsAnInterruptOfItsCaller() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, freePort(), listener::destroyForcibly, message -> {},
        askedPort -> List.of(), DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    guard.close();
    Thread.currentThread()
        .interrupt();

    guard.close();

    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void closeWaitShorterThanTheThirdQueryDropsItsReportSaysSoAndNothingArrivesAfter() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger asked = new AtomicInteger();
    CountDownLatch destroyed = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicBoolean slowQueryRunning = new AtomicBoolean();
    PortListeners slowAfterTheDestroy = askedPort -> {
      if (asked.incrementAndGet() > 1) {
        slowQueryRunning.set(true);
        try {
          Thread.sleep(Duration.ofSeconds(5));
        } finally {
          slowQueryRunning.set(false);
        }
      }
      return List.of(new PortListener("*"));
    };
    SandboxTimeouts shortClose = DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardCloseWait(Duration.ofMillis(600));
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, reported::add, slowAfterTheDestroy, shortClose);
    assertThat(destroyed.await(5, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    guard.close();

    Duration took = Duration.ofNanos(System.nanoTime() - closing);
    boolean queryRanPastTheClose = slowQueryRunning.get();
    final List<String> byTheClose = List.copyOf(reported);
    Thread.sleep(Duration.ofSeconds(1));
    assertThat(took)
        .isLessThan(Duration.ofMillis(600 + 200));
    assertThat(queryRanPastTheClose)
        .isFalse();
    assertThat(byTheClose)
        .hasSize(3);
    assertThat(byTheClose.getLast())
        .isEqualTo("control-plane bind guard's report after the destroy of the process tree of pid=" + listener.pid()
            + " had not arrived within the bind guard close wait of 600 ms, so the close dropped it.");
    assertThat(reported)
        .isEqualTo(byTheClose);
  }

  @Test
  void closeWaitShorterThanTheLastUserWaitStillLeavesOneLineForTheAct() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch asked = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicInteger queries = new AtomicInteger();
    PortListeners heldOnTheReport = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        queries.incrementAndGet();
        return List.of(new PortListener("*"));
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
        asked.countDown();
        release.await();
        return List.of();
      }
    };
    AtomicLong destroyedAt = new AtomicLong();
    CountDownLatch closed = new CountDownLatch(1);
    Thread closing = Thread.currentThread();
    Process heldOnceDestroyed = heldOffTheClosingThreadOnceDestroyed(listener, destroyedAt, closing, closed);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(heldOnceDestroyed, port, () -> {
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, reported::add,
        heldOnTheReport, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
            .withBindGuardCloseWait(Duration.ofMillis(50)));
    assertThat(asked.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    closed.countDown();

    final long closeReturned = System.nanoTime();
    final List<String> byTheClose = List.copyOf(reported);
    final int queriedByTheClose = queries.get();
    release.countDown();
    Thread.sleep(500);
    assertThat(destroyedAt.get())
        .isPositive()
        .isLessThan(closeReturned);
    assertThat(byTheClose)
        .hasSize(2)
        .endsWith("control-plane bind guard found port " + port + " bound outside loopback and destroyed the process tree of pid="
            + listener.pid() + ", but its reports had not arrived within the bind guard close wait of 50 ms, so the close dropped them.");
    assertThat(reported)
        .isEqualTo(byTheClose);
    assertThat(queries)
        .hasValue(queriedByTheClose);
  }

  private static Process heldOffTheClosingThreadOnceDestroyed(Process real, AtomicLong destroyedAt, Thread closing,
      CountDownLatch closed) {
    return new ProcessDouble() {
      @Override
      public OutputStream getOutputStream() {
        return real.getOutputStream();
      }

      @Override
      public InputStream getInputStream() {
        return real.getInputStream();
      }

      @Override
      public InputStream getErrorStream() {
        return real.getErrorStream();
      }

      @Override
      public int waitFor() throws InterruptedException {
        return real.waitFor();
      }

      @Override
      public int exitValue() {
        return real.exitValue();
      }

      @Override
      public void destroy() {
        real.destroy();
      }

      @Override
      public long pid() {
        if (destroyedAt.get() != 0 && Thread.currentThread() != closing) {
          try {
            closed.await(10, TimeUnit.SECONDS);
          } catch (InterruptedException _) {
            Thread.currentThread()
                .interrupt();
          }
        }
        return real.pid();
      }
    };
  }

  @Test
  void consumerClosingTheGuardFromItsOwnReportDoesNotWaitOnItself() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicReference<SandboxControlPlaneBindGuard> started = new AtomicReference<>();
    CountDownLatch closed = new CountDownLatch(1);
    AtomicLong closeTook = new AtomicLong();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      if (message.contains("non-loopback")) {
        long closing = System.nanoTime();
        started.get()
            .close();
        closeTook.set(System.nanoTime() - closing);
        closed.countDown();
      }
    }, askedPort -> List.of(new PortListener("*")), SHORT_POLL, Duration.ofSeconds(30));
    started.set(guard);

    assertThat(closed.await(10, TimeUnit.SECONDS))
        .isTrue();
    assertThat(Duration.ofNanos(closeTook.get()))
        .isLessThan(DEFAULTS.bindGuardStillListeningWait()
            .plusSeconds(1));
  }

  @Test
  void guardAsksAtTheConfiguredPollIntervalAfterItsFirstPollToo() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger asked = new AtomicInteger();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {},
        askedPort -> {
          asked.incrementAndGet();
          return List.of();
        }, DEFAULTS.withBindGuardPollInterval(Duration.ofMillis(20)))) {
      Thread.sleep(4000);
    }

    assertThat(asked.get())
        .isGreaterThanOrEqualTo(12);
  }

  @Test
  void failureArrivingAfterTheCloseReturnedIsNotReported() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    CountDownLatch asked = new CountDownLatch(1);
    CountDownLatch fail = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, reported::add,
        askedPort -> {
          asked.countDown();
          awaitThroughInterrupts(fail);
          throw new IOException("netstat failed as the guard closed");
        }, SHORT_POLL, Duration.ofSeconds(60));
    assertThat(asked.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    fail.countDown();
    Thread.sleep(500);

    assertThat(reported)
        .isEmpty();
  }

  @Test
  void failureArrivingAfterTheCloseReturnedPastTheBlindLimitDestroysNothing() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger actions = new AtomicInteger();
    AtomicInteger asked = new AtomicInteger();
    CountDownLatch blind = new CountDownLatch(1);
    CountDownLatch fail = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, actions::incrementAndGet, message -> {},
        askedPort -> {
          if (asked.incrementAndGet() > 1) {
            blind.countDown();
            awaitThroughInterrupts(fail);
          }
          throw new IOException("the query failed");
        }, SHORT_POLL, Duration.ofMillis(1));
    assertThat(blind.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    fail.countDown();
    Thread.sleep(500);

    assertThat(actions)
        .hasValue(0);
  }

  @Test
  void reportOfferedAfterTheCloseReachesNoConsumerThatWasBlockedThroughIt() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> delivered = new CopyOnWriteArrayList<>();
    CountDownLatch consumerBlocked = new CountDownLatch(1);
    CountDownLatch releaseConsumer = new CountDownLatch(1);
    CountDownLatch askedAgain = new CountDownLatch(1);
    CountDownLatch answer = new CountDownLatch(1);
    AtomicInteger asked = new AtomicInteger();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, message -> {
      delivered.add(message);
      consumerBlocked.countDown();
      awaitQuietly(releaseConsumer);
    }, askedPort -> {
      if (asked.incrementAndGet() == 1) {
        throw new IOException("the first query failed");
      }
      askedAgain.countDown();
      awaitThroughInterrupts(answer);
      return List.of();
    }, SHORT_POLL, Duration.ofSeconds(30));
    assertThat(consumerBlocked.await(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(askedAgain.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    answer.countDown();
    Thread.sleep(300);
    releaseConsumer.countDown();
    Thread.sleep(300);

    assertThat(delivered)
        .singleElement()
        .asString()
        .contains("has no answer from netstat");
  }

  @Test
  void reportQueryStillRunningWhenCloseReturnsIsNoQueryAfterTheClose() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicBoolean reportQueryRunning = new AtomicBoolean();
    AtomicInteger asked = new AtomicInteger();
    CountDownLatch destroyed = new CountDownLatch(1);
    PortListeners slowReportQuery = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return asked.incrementAndGet() == 1 ? List.of(new PortListener("*")) : List.of();
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) {
        reportQueryRunning.set(true);
        try {
          Thread.sleep(1500);
        } catch (InterruptedException _) {
          long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
          while (System.nanoTime() < until) {
            SandboxedPayloadRows.pause(Duration.ofMillis(10));
          }
          Thread.currentThread()
              .interrupt();
        } finally {
          reportQueryRunning.set(false);
        }
        return List.of();
      }
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, message -> {}, slowReportQuery, DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    assertThat(destroyed.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();

    assertThat(reportQueryRunning)
        .isFalse();
  }

  @Test
  void netstatReportQueryProcessIsGoneWhenCloseReturns(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path answered = scratch.resolve("answered");
    Path reportPid = scratch.resolve("report-pid");
    Path netstat = fakeNetstat(scratch, "[ \"$1\" = -anv ] && { echo $$ > " + reportPid + ".tmp; /bin/mv " + reportPid + ".tmp "
        + reportPid + "; exec /bin/sleep 8; }\n"
        + "if [ ! -e " + answered + " ]; then : > " + answered + "; " + HEADER.strip() + "; echo 'tcp4 0 0 *." + port
        + " *.* LISTEN'; exit 0; fi\n" + HEADER + "exit 0\n");
    CountDownLatch destroyed = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, message -> {}, new NetstatPortListeners(netstat, DEFAULTS.bindGuardQueryTimeout()), DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    assertThat(destroyed.await(10, TimeUnit.SECONDS))
        .isTrue();
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (!Files.exists(reportPid) && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    long reportQuery = Long.parseLong(Files.readString(reportPid)
        .strip());

    try {
      long closing = System.nanoTime();
      guard.close();
      Duration took = Duration.ofNanos(System.nanoTime() - closing);

      assertThat(ProcessHandle.of(reportQuery)
          .filter(ProcessHandle::isAlive))
          .isEmpty();
      assertThat(took)
          .isLessThan(DEFAULTS.bindGuardQueryTimeout()
              .dividedBy(2));
    } finally {
      ProcessHandle.of(reportQuery)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
  }

  @Test
  void secondCloseReturnsOnlyOnceTheGuardHasStopped() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger asked = new AtomicInteger();
    CountDownLatch destroyed = new CountDownLatch(1);
    List<Long> deliveredAt = new CopyOnWriteArrayList<>();
    PortListeners slowThirdQuery = askedPort -> {
      if (asked.incrementAndGet() == 1) {
        return List.of(new PortListener("*"));
      }
      Thread.sleep(400);
      return List.of();
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, message -> deliveredAt.add(System.nanoTime()), slowThirdQuery, DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    assertThat(destroyed.await(5, TimeUnit.SECONDS))
        .isTrue();
    Thread first = new Thread(guard::close);
    first.start();
    Thread.sleep(50);

    guard.close();
    long secondReturned = System.nanoTime();
    first.join(10_000);

    assertThat(deliveredAt)
        .hasSize(3)
        .allSatisfy(at -> assertThat(at)
            .isLessThan(secondReturned));
  }

  @Test
  void noDestroyLandsAfterCloseReturnsWhateverTheCloseWait() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    AtomicLong destroyedAt = new AtomicLong();
    PortListeners heldReport = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return List.of(new PortListener("*"));
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
        judged.countDown();
        release.await();
        return List.of();
      }
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(100);
      while (System.nanoTime() < until) {
        Thread.onSpinWait();
      }
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, message -> {}, heldReport, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardCloseWait(Duration.ofMillis(20)));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    long closeReturned = System.nanoTime();
    Thread.sleep(500);
    release.countDown();

    assertThat(destroyedAt.get())
        .isPositive()
        .isLessThan(closeReturned);
  }

  @Test
  void closeDuringTheLastUserWaitDestroysAtOnceAndReportsTheLastUsersUnread() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch judged = new CountDownLatch(1);
    AtomicLong destroyedAt = new AtomicLong();
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicInteger asked = new AtomicInteger();
    PortListeners heldReport = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return asked.incrementAndGet() == 1 ? List.of(new PortListener("*")) : List.of();
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
        judged.countDown();
        Thread.sleep(Duration.ofSeconds(30));
        return List.of();
      }
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      destroyedAt.set(System.nanoTime());
      listener.destroyForcibly();
    }, reported::add, heldReport, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardLastUserWait(Duration.ofSeconds(10)));
    assertThat(judged.await(5, TimeUnit.SECONDS))
        .isTrue();
    long closing = System.nanoTime();

    guard.close();

    assertThat(Duration.ofNanos(destroyedAt.get() - closing))
        .isPositive()
        .isLessThan(Duration.ofMillis(500));
    assertThat(reported.getFirst())
        .contains("non-loopback");
    assertThat(reported.get(1))
        .contains("The kernel's last user of this socket was not read");
    assertThat(reported.getLast())
        .contains("after the destroy: nothing listens outside loopback");
  }

  @Test
  void closeAtTheVerdictUnderEveryDefaultKeepsTheThirdReportOfHangingQuery(@TempDir Path scratch) throws Exception {
    List<String> dropped = new ArrayList<>();
    for (int round = 0; round < 3; round++) {
      Path directory = Files.createDirectory(scratch.resolve("r" + round));
      Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
      int port = freePort();
      Path answered = directory.resolve("answered");
      Path netstat = fakeNetstat(directory, "[ \"$1\" = -anv ] && { /bin/sleep 1; " + HEADER.strip() + "; exit 0; }\n"
          + "if [ ! -e " + answered + " ]; then : > " + answered + "; " + HEADER.strip() + "; echo 'tcp4 0 0 *." + port
          + " *.* LISTEN'; exit 0; fi\n( exec 1>&-; exec /bin/sleep 8 ) &\nexit 0\n");
      NetstatPortListeners real = new NetstatPortListeners(netstat, DEFAULTS.bindGuardQueryTimeout());
      CountDownLatch judged = new CountDownLatch(1);
      PortListeners closedAtTheVerdict = new PortListeners() {
        @Override
        public List<PortListener> listeningOn(int askedPort) throws IOException, InterruptedException {
          return real.listeningOn(askedPort);
        }

        @Override
        public List<Long> lastUsersOf(int askedPort) throws IOException, InterruptedException {
          judged.countDown();
          return real.lastUsersOf(askedPort);
        }
      };
      List<String> reported = new CopyOnWriteArrayList<>();
      SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, port, payload::destroyForcibly, reported::add,
          closedAtTheVerdict, DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
      try {
        assertThat(judged.await(10, TimeUnit.SECONDS))
            .isTrue();
        guard.close();
      } finally {
        payload.destroyForcibly();
      }
      if (reported.isEmpty() || !reported.getLast()
          .contains("after the destroy could not be read")) {
        dropped.add("round " + round + " reports " + reported);
      }
    }

    assertThat(dropped)
        .isEmpty();
  }

  @Test
  void closeAtTheVerdictWhoseDestroyIsSlowCountsItsWaitFromTheDestroyAndKeepsTheThirdReport(@TempDir Path scratch) throws Exception {
    Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
    int port = freePort();
    Path answered = scratch.resolve("answered");
    Path netstat = fakeNetstat(scratch, "[ \"$1\" = -anv ] && { /bin/sleep 1; " + HEADER.strip() + "; exit 0; }\n"
        + "if [ ! -e " + answered + " ]; then : > " + answered + "; " + HEADER.strip() + "; echo 'tcp4 0 0 *." + port
        + " *.* LISTEN'; exit 0; fi\n( exec 1>&-; exec /bin/sleep 8 ) &\nexit 0\n");
    NetstatPortListeners real = new NetstatPortListeners(netstat, DEFAULTS.bindGuardQueryTimeout());
    CountDownLatch judged = new CountDownLatch(1);
    PortListeners closedAtTheVerdict = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) throws IOException, InterruptedException {
        return real.listeningOn(askedPort);
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws IOException, InterruptedException {
        judged.countDown();
        return real.lastUsersOf(askedPort);
      }
    };
    List<String> reported = new CopyOnWriteArrayList<>();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, port, () -> {
      spin(Duration.ofMillis(600));
      payload.destroyForcibly();
    }, reported::add, closedAtTheVerdict, DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    try {
      assertThat(judged.await(10, TimeUnit.SECONDS))
          .isTrue();
      guard.close();
    } finally {
      payload.destroyForcibly();
    }

    assertThat(reported)
        .last()
        .asString()
        .contains("after the destroy could not be read");
  }

  @Test
  void closeAtTheVerdictKeepsTheThirdReportWhoseThreadIsHeldPastTheQuerysDeadline(@TempDir Path scratch) throws Exception {
    Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
    int port = freePort();
    CountDownLatch verdict = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicLong handedOver = new AtomicLong();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, port, payload::destroyForcibly, reported::add,
        heldPastTheThirdQuerysDeadline(scratch, port, verdict, handedOver), DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    try {
      assertThat(verdict.await(10, TimeUnit.SECONDS))
          .isTrue();
      guard.close();
    } finally {
      payload.destroyForcibly();
    }

    assertThat(handedOver.get())
        .isPositive();
    assertThat(reported)
        .last()
        .asString()
        .contains("after the destroy could not be read");
  }

  @Test
  void closeWithConsumerBlockedOnTheThirdReportEndsWithinTheDeliveryAllowanceOfItsHandOver(@TempDir Path scratch) throws Exception {
    Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
    int port = freePort();
    CountDownLatch verdict = new CountDownLatch(1);
    AtomicLong handedOver = new AtomicLong();
    CountDownLatch release = new CountDownLatch(1);
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, port, payload::destroyForcibly, message -> {
      if (message.contains("after the destroy")) {
        awaitQuietly(release);
      }
    }, heldPastTheThirdQuerysDeadline(scratch, port, verdict, handedOver), DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    long returned;
    try {
      assertThat(verdict.await(10, TimeUnit.SECONDS))
          .isTrue();
      guard.close();
      returned = System.nanoTime();
    } finally {
      release.countDown();
      payload.destroyForcibly();
    }

    assertThat(Duration.ofNanos(returned - handedOver.get()))
        .isGreaterThanOrEqualTo(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE)
        .isLessThan(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE.plus(LateWake.TIMER_MARGIN));
  }

  private static PortListeners heldPastTheThirdQuerysDeadline(Path scratch, int port, CountDownLatch verdict, AtomicLong handedOver)
      throws IOException {
    Path answered = scratch.resolve("answered");
    Path netstat = fakeNetstat(scratch, "[ \"$1\" = -anv ] && { /bin/sleep 1; " + HEADER.strip() + "; exit 0; }\n"
        + "if [ ! -e " + answered + " ]; then : > " + answered + "; " + HEADER.strip() + "; echo 'tcp4 0 0 *." + port
        + " *.* LISTEN'; exit 0; fi\n( exec 1>&-; exec /bin/sleep 8 ) &\nexit 0\n");
    NetstatPortListeners real = new NetstatPortListeners(netstat, DEFAULTS.bindGuardQueryTimeout());
    return new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) throws IOException, InterruptedException {
        if (verdict.getCount() > 0) {
          return real.listeningOn(askedPort);
        }
        try {
          return real.listeningOn(askedPort);
        } finally {
          spin(Duration.ofMillis(600));
          handedOver.set(System.nanoTime());
        }
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws IOException, InterruptedException {
        verdict.countDown();
        return real.lastUsersOf(askedPort);
      }
    };
  }

  @Test
  void blindActCutShortByTheCloseWaitIsNeverReportedAsPortBoundOutsideLoopback() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch acting = new CountDownLatch(1);
    List<String> reported = new CopyOnWriteArrayList<>();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      acting.countDown();
      SandboxedPayloadRows.pause(Duration.ofMillis(400));
      listener.destroyForcibly();
    }, reported::add, askedPort -> {
      throw new IOException("netstat failed");
    }, DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardBlindLimit(Duration.ofMillis(1))
        .withBindGuardCloseWait(Duration.ofMillis(100)));
    assertThat(acting.await(5, TimeUnit.SECONDS))
        .isTrue();

    guard.close();
    Thread.sleep(600);

    assertThat(reported)
        .isNotEmpty()
        .noneMatch(line -> line.contains("bound outside loopback"))
        .anyMatch(line -> line.contains("no answer from netstat"));
  }

  @Test
  void lineSayingTheReportAfterTheDestroyDidNotArriveComesOnlyAfterTheViolationReport() throws Exception {
    List<String> broken = new ArrayList<>();
    for (int round = 0; round < 30; round++) {
      Process payload = TestProcesses.start(List.of("/bin/sleep", "60"));
      CountDownLatch destroyed = new CountDownLatch(1);
      List<String> reported = new CopyOnWriteArrayList<>();
      SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(payload, 9, () -> {
        payload.destroyForcibly();
        destroyed.countDown();
      }, reported::add, askedPort -> List.of(new PortListener("*")), DEFAULTS.withBindGuardPollInterval(Duration.ofMillis(5))
          .withBindGuardCloseWait(Duration.ofNanos(1 + round * 50_000L)));
      try {
        assertThat(destroyed.await(5, TimeUnit.SECONDS))
            .isTrue();
        guard.close();
      } finally {
        payload.destroyForcibly();
      }
      boolean saysTheReportAfterTheDestroyIsMissing = reported.stream()
          .anyMatch(line -> line.contains("report after the destroy"));
      if (saysTheReportAfterTheDestroyIsMissing && reported.stream()
          .noneMatch(line -> line.contains("non-loopback"))) {
        broken.add("round " + round + " " + reported);
      }
    }

    assertThat(broken)
        .isEmpty();
  }

  @Test
  void interruptArrivingWhileCloseWaitsForTheDestroysReportsIsKept() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger asked = new AtomicInteger();
    CountDownLatch destroyed = new CountDownLatch(1);
    PortListeners slowThirdQuery = askedPort -> {
      if (asked.incrementAndGet() == 1) {
        return List.of(new PortListener("*"));
      }
      Thread.sleep(600);
      return List.of();
    };
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      listener.destroyForcibly();
      destroyed.countDown();
    }, message -> {}, slowThirdQuery, DEFAULTS.withBindGuardPollInterval(SHORT_POLL));
    assertThat(destroyed.await(5, TimeUnit.SECONDS))
        .isTrue();
    Thread closer = Thread.currentThread();
    Thread interrupter = new Thread(() -> {
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      closer.interrupt();
    });
    interrupter.start();

    guard.close();
    boolean kept = Thread.interrupted();
    interrupter.join();

    assertThat(kept)
        .isTrue();
  }

  @Test
  void configuredQueryTimeoutReachesTheRealQuery() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, TestHostTools.netstat(DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
            .withBindGuardQueryTimeout(Duration.ofNanos(1))),
        DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
            .withBindGuardQueryTimeout(Duration.ofNanos(1)))) {
      awaitReports(reported, 1);
    }

    assertThat(reported.getFirst())
        .containsPattern("did not answer within PT0\\.000000001S|output still held open past its PT0\\.000000001S deadline");
  }

  @Test
  void configuredQueryTimeoutEndsTheQueryAndIsNamedWhenNetstatNeverAnswers(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    Path netstat = fakeNetstat(scratch, "exec /bin/sleep 60\n");
    SandboxTimeouts timeouts = DEFAULTS.withBindGuardPollInterval(SHORT_POLL)
        .withBindGuardQueryTimeout(Duration.ofMillis(50));
    long begun = System.nanoTime();
    Duration tookToTheReport;

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly, reported::add,
        new NetstatPortListeners(netstat, timeouts.bindGuardQueryTimeout()), timeouts)) {
      awaitReports(reported, 1);
      tookToTheReport = Duration.ofNanos(System.nanoTime() - begun);
    }

    assertThat(reported.getFirst())
        .contains("did not answer within PT0.05S");
    assertThat(tookToTheReport)
        .isBetween(timeouts.bindGuardQueryTimeout(), timeouts.bindGuardQueryTimeout()
            .plus(Duration.ofMillis(500)));
  }

  @Test
  void statedNumbersAreWhatTheGuardRunsOn() {
    assertThat(DEFAULTS.bindGuardPollInterval())
        .isEqualTo(Duration.ofMillis(500));
    assertThat(DEFAULTS.bindGuardQueryTimeout())
        .isEqualTo(Duration.ofSeconds(3));
    assertThat(DEFAULTS.bindGuardBlindLimit())
        .isEqualTo(Duration.ofSeconds(15));
    assertThat(DEFAULTS.bindGuardLastUserWait())
        .isEqualTo(Duration.ofMillis(250));
    assertThat(DEFAULTS.bindGuardStillListeningWait())
        .isEqualTo(Duration.ofMillis(300));
    assertThat(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE)
        .isEqualTo(Duration.ofMillis(200));
    assertThat(DEFAULTS.effectiveBindGuardCloseWait())
        .isEqualTo(Duration.ofMillis(3500));
  }

  @Test
  void answerEndsTheBlindTimeWithOneLineAndNewFailuresGetNewBound() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicInteger asked = new AtomicInteger();
    List<String> reported = new CopyOnWriteArrayList<>();
    PortListeners flapping = askedPort -> {
      if (asked.incrementAndGet() % 4 != 0) {
        throw new IOException("the query failed for now");
      }
      return List.of();
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, flapping, Duration.ofMillis(100), Duration.ofSeconds(2))) {
      assertThat(listener.waitFor(4, TimeUnit.SECONDS))
          .isFalse();
    }

    assertThat(reported)
        .hasSizeGreaterThan(2)
        .allSatisfy(message -> assertThat(message)
            .containsAnyOf("no answer from netstat", "answers again"));
    assertThat(reported.get(1))
        .contains("answers again about port " + port);
  }

  @Test
  void netstatSlowerThanThePollIntervalIsStillAnAnswer(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    Path netstat = fakeNetstat(scratch, "/bin/sleep 1\nexec /usr/sbin/netstat \"$@\"\n");
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(netstat, Duration.ofSeconds(5)), Duration.ofMillis(100), Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 1);
    }

    assertThat(reported.getFirst())
        .contains("(wildcard address \"*\")");
  }

  @Test
  void oneFailedStartDoesNotEndTheGuard() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    NetstatPortListeners real = TestHostTools.netstat(DEFAULTS);
    AtomicBoolean first = new AtomicBoolean(true);
    List<String> reported = new CopyOnWriteArrayList<>();
    PortListeners failingOnce = askedPort -> {
      if (first.getAndSet(false)) {
        throw new IOException("the first start failed");
      }
      return real.listeningOn(askedPort);
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, failingOnce, Duration.ofMillis(100), Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 3);
    }

    assertThat(reported.getFirst())
        .contains("no answer from netstat", "the first start failed");
    assertThat(reported.get(1))
        .contains("answers again");
    assertThat(reported.get(2))
        .contains("(wildcard address \"*\")");
  }

  @Test
  void nothingThrownInsideThePollCancelsTheSchedule() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    NetstatPortListeners real = TestHostTools.netstat(DEFAULTS);
    AtomicInteger asked = new AtomicInteger();
    PortListeners failingEachWay = askedPort -> switch (asked.incrementAndGet()) {
      case 1 -> throw new StubError();
      case 2 -> throw new IllegalStateException("a runtime failure");
      case 3 -> throw new IOException("an input failure");
      default -> real.listeningOn(askedPort);
    };
    Consumer<String> refusing = message -> {
      throw new IllegalStateException("diagnostics refused");
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        refusing, failingEachWay, SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    }
  }

  @Test
  void violationActionThatThrowsStillStopsTheGuardReportsAndHandsTheFailureToTheThread() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    List<String> reported = new CopyOnWriteArrayList<>();
    List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    IllegalStateException refusal = new IllegalStateException("destroy refused");
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      throw refusal;
    }, reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      awaitReports(reported, 3);
      Thread.sleep(DEFAULTS.bindGuardPollInterval()
          .multipliedBy(4)
          .toMillis());
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(reported)
        .hasSize(3);
    assertThat(uncaught)
        .containsExactly(refusal);
  }

  @Test
  void anUncaughtHandlerThatThrowsDoesNotCancelTheScheduleEither() throws Exception {
    int port = freePort();
    listener = listening("0.0.0.0", port);
    AtomicInteger asked = new AtomicInteger();
    NetstatPortListeners real = TestHostTools.netstat(DEFAULTS);
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {
      throw new IllegalStateException("handler refused");
    });

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        message -> {
          throw new IllegalStateException("diagnostics refused");
        }, askedPort -> {
          if (asked.incrementAndGet() == 1) {
            throw new IOException("the first start failed");
          }
          return real.listeningOn(askedPort);
        }, SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }
  }

  @Test
  void queryStillRunningWhenTheGuardClosesIsDestroyedAndReportsNothing(@TempDir Path scratch) throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path pid = scratch.resolve("pid");
    Path netstat = fakeNetstat(scratch, "echo $$ > " + pid + ".tmp\n/bin/mv " + pid + ".tmp " + pid + "\nexec /bin/sleep 60\n");
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(netstat, Duration.ofSeconds(60)), SHORT_POLL, Duration.ofSeconds(120))) {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
      while (!Files.exists(pid) && System.nanoTime() < deadline) {
        Thread.sleep(20);
      }
    }

    assertThat(goneWithin(Long.parseLong(Files.readString(pid)
        .strip())))
        .isTrue();
    assertThat(reported)
        .isEmpty();
    assertThat(listener.isAlive())
        .isTrue();
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "exit one|exit 1",
      "exit two|exit 2",
      "killed|kill -9 $$",
      "nothing at all|exit 0",
      "stderr with exit zero|printf 'Proto Recv-Q Send-Q\\n'; echo refused >&2; exit 0",
      "rows without a header|echo 'tcp4 0 0 127.0.0.1.9 *.* LISTEN'; exit 0",
      "a wildcard beside a failure|printf 'Proto Recv-Q Send-Q\\ntcp4 0 0 *.9 *.* LISTEN\\n'; exit 1",
      "a loopback row beside a failure|printf 'Proto Recv-Q Send-Q\\ntcp4 0 0 127.0.0.1.9 *.* LISTEN\\n'; exit 1",
      "a row too short to read|printf 'Proto Recv-Q Send-Q\\ntcp4 0 0\\n'; exit 0",
  })
  void netstatGivingAnyOfTheseIsNoAnswer(String shape, String body, @TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, body + "\n");

    assertThat(catchThrowable(() -> new NetstatPortListeners(netstat, Duration.ofSeconds(10)).listeningOn(9)))
        .isInstanceOf(IOException.class);
  }

  @Test
  void headerWithNoRowIsNothingBound(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, HEADER);

    assertThat(new NetstatPortListeners(netstat, Duration.ofSeconds(10)).listeningOn(9))
        .isEmpty();
  }

  @Test
  void outputLargerThanAnyPipeIsAnAnswer(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, HEADER + "/usr/bin/yes 'tcp4 0 0 127.0.0.1.1 *.* ESTABLISHED' | /usr/bin/head -n 100000\n"
        + "echo 'tcp4 0 0 *.9 *.* LISTEN'\n");

    assertThat(new NetstatPortListeners(netstat, Duration.ofSeconds(20)).listeningOn(9))
        .containsExactly(new PortListener("*"));
  }

  @Test
  void errorsLargerThanAnyPipeAreNoAnswerRatherThanHanging(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, "/usr/bin/yes 'an error' | /usr/bin/head -n 100000 >&2\n" + HEADER);

    assertThat(catchThrowable(() -> new NetstatPortListeners(netstat, Duration.ofSeconds(20)).listeningOn(9)))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("wrote to stderr");
  }

  @Test
  void queryAsksTheFixedPathWithItsFixedArguments(@TempDir Path scratch) throws Exception {
    Path asked = scratch.resolve("asked");
    Path netstat = fakeNetstat(scratch, "echo \"$@\" >> " + asked + "\n" + HEADER);
    NetstatPortListeners query = new NetstatPortListeners(netstat, Duration.ofSeconds(10));

    query.listeningOn(9);
    query.lastUsersOf(9);

    assertThat(Files.readAllLines(asked))
        .containsExactly("-an -p tcp", "-anv -p tcp");
  }

  @Test
  void reportQueryRunsOnlyOnViolationAndItsColumnsNeverDecide(@TempDir Path scratch) throws Exception {
    int port = 47999;
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    Path asked = scratch.resolve("asked");
    Path netstat = fakeNetstat(scratch, "echo \"$1\" >> " + asked + "\n" + HEADER
        + "if [ \"$1\" = -anv ]; then echo 'tcp4 0 0 *." + port + " *.* LISTEN 0 0 0 0 spoof:1 00100 00000006 0'; "
        + "else echo 'tcp4 0 0 127.0.0.1." + port + " *.* LISTEN'; fi\n");

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        message -> {}, new NetstatPortListeners(netstat, Duration.ofSeconds(10)), SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(1, TimeUnit.SECONDS))
          .isFalse();
    }

    assertThat(Files.readAllLines(asked))
        .doesNotContain("-anv");
  }

  @Test
  void nameForgingColumnsInTheReportQueryChangesOnlyTheReport(@TempDir Path scratch) throws Exception {
    int port = 47999;
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    Path netstat = fakeNetstat(scratch, HEADER
        + "if [ \"$1\" = -anv ]; then echo 'tcp4 0 0 127.0.0.1." + port + " *.* LISTEN 0 0 0 0 spoof 127.0.0.1:77 00100 00000006 0'; "
        + "else echo 'tcp4 0 0 *." + port + " *.* LISTEN'; fi\n");

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, new NetstatPortListeners(netstat, Duration.ofSeconds(10)), SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      awaitReports(reported, 1);
    }

    assertThat(reported.getFirst())
        .contains("(wildcard address \"*\")");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "*.9|false|wildcard address \"*\"",
      "127.0.0.1.9|true|127.0.0.1",
      "127.0.0.2.9|true|127.0.0.2",
      "::1.9|true|0:0:0:0:0:0:0:1",
      "::ffff:127.0.0.1.9|true|127.0.0.1",
      "192.0.2.7.9|false|192.0.2.7",
      ".9|false|unreadable address \"\"",
      "[].9|false|unreadable address \"[]\"",
      ":9|false|unreadable address \":9\"",
      "[]:9|false|unreadable address \"[]:9\"",
      "fe80::1%lo0.9|false|fe80:0:0:0:0:0:0:1%lo0",
      "fda4:fc1c:660:3d.9|false|unreadable address \"fda4:fc1c:660:3d\"",
      "fe80::40d:fddd:d.9|false|fe80:0:0:0:0:40d:fddd:d",
      "localhost.9|false|unreadable address \"localhost\"",
      "::ffff:192.168.0.9|false|unreadable address \"::ffff:192.168.0\"",
  })
  void listeningRowOnThePortReadsItsAddressWithoutTheResolverAndNeverDropsIt(
      String local,
      boolean safe,
      String description
  ) throws Exception {
    List<PortListener> listed = NetstatPortListeners.parse(List.of("tcp6       0      0  " + local + "   *.*    LISTEN"), 9);

    assertThat(listed)
        .hasSize(1);
    assertThat(listed.getFirst()
        .check())
        .isEqualTo(new BoundAddressCheck(safe, description));
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "tcp4 0 0 *.90 *.* LISTEN",
      "tcp4 0 0 *.19 *.* LISTEN",
      "tcp4 0 0 127.0.0.1.9 192.0.2.7.500 ESTABLISHED",
      "tcp4 0 0 *.9 *.* CLOSED",
      "tcp6 0 0 fda4:fc1c:660:3d.47141 *.* LISTEN",
  })
  void rowOfAnotherPortOrStateIsNoListenerOnThePort(String row) throws Exception {
    assertThat(NetstatPortListeners.parse(List.of(row), 9))
        .isEmpty();
  }

  @Test
  void truncatedIpv6RowStillMatchesItsPort() throws Exception {
    assertThat(NetstatPortListeners.parse(List.of("tcp6 0 0 fda4:fc1c:660:3d.47141 *.* LISTEN"), 47141))
        .containsExactly(new PortListener("fda4:fc1c:660:3d"));
  }

  @Test
  void lastUserIsReadFromTheRowWhateverItsNameHolds() {
    assertThat(NetstatPortListeners.parseLastUsers(List.of(
        "tcp4 0 0 *.9 *.* LISTEN 0 0 131072 131072 Brave Browser He:55380  00102 00000008 0000000001",
        "tcp4 0 0 *.9 *.* LISTEN 0 0 131072 131072 :57635  00100 00000006 0000000001",
        "tcp4 0 0 *.8 *.* LISTEN 0 0 131072 131072 other:1  00100 00000006 0000000001"
    ), 9))
        .containsExactly(55380L, 57635L);
  }

  @Test
  void ipv6AndDualStackWildcardRowsThroughTheQueryAreListenersOnThePort(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, HEADER + "echo 'tcp6       0      0  *.9                    *.*                    LISTEN     '\n"
        + "echo 'tcp46      0      0  *.9                    *.*                    LISTEN     '\n");

    assertThat(new NetstatPortListeners(netstat, Duration.ofSeconds(5)).listeningOn(9))
        .containsExactly(new PortListener("*"), new PortListener("*"));
  }

  @Test
  void stderrWrittenAfterTheExitByChildHoldingItIsStillNoAnswer(@TempDir Path scratch) throws Exception {
    Path netstat = fakeNetstat(scratch, HEADER + "( exec 1>&-; /bin/sleep 0.3; echo 'netstat: late failure' >&2 ) &\nexit 0\n");

    assertThat(catchThrowable(() -> new NetstatPortListeners(netstat, Duration.ofSeconds(5)).listeningOn(9)))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("late failure");
  }

  @Test
  void reportQueryThatNeverAnswersHoldsTheDestroyNoLongerThanItsShortWait() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch release = new CountDownLatch(1);
    AtomicLong answeredAt = new AtomicLong();
    AtomicLong destroyedAt = new AtomicLong();
    PortListeners stuckOnTheReport = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        answeredAt.compareAndSet(0, System.nanoTime());
        return List.of(new PortListener("*"));
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
        release.await();
        return List.of();
      }
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      destroyedAt.compareAndSet(0, System.nanoTime());
      listener.destroyForcibly();
    }, message -> {}, stuckOnTheReport, SHORT_POLL, Duration.ofSeconds(30))) {
      assertThat(listener.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      release.countDown();
    }

    assertThat(Duration.ofNanos(destroyedAt.get() - answeredAt.get()))
        .isGreaterThanOrEqualTo(DEFAULTS.bindGuardLastUserWait())
        .isLessThan(DEFAULTS.bindGuardLastUserWait()
            .plusMillis(500));
  }

  @Test
  void loopbackListenersPidIsNeverNamedAsLastUserOfTheViolatingSocket() {
    assertThat(NetstatPortListeners.parseLastUsers(List.of(
        "tcp4 0 0 127.0.0.1.9 *.* LISTEN 0 0 131072 131072 healthy:111  00100 00000006 0000000001",
        "tcp6 0 0 ::1.9 *.* LISTEN 0 0 131072 131072 healthy:112  00100 00000006 0000000001",
        "tcp4 0 0 *.9 *.* LISTEN 0 0 131072 131072 stray:222  00100 00000006 0000000001",
        "tcp4 0 0 .9 *.* LISTEN 0 0 131072 131072 unreadable:333  00100 00000006 0000000001"
    ), 9))
        .containsExactly(222L, 333L);
  }

  @Test
  void failedDestroyIsNeverReportedAsListenerOutsideTheTree() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {});

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      throw new IllegalStateException("the tree could not be walked");
    }, reported::add, askedPort -> List.of(new PortListener("*")), SHORT_POLL, Duration.ofSeconds(30))) {
      awaitReports(reported, 3);
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(reported.get(1))
        .contains("Destroying the process tree of pid=" + listener.pid() + " failed", "the tree could not be walked");
    assertThat(reported.getLast())
        .contains("the destroy failed, so the process tree may still hold it", "Listening outside loopback: (wildcard address \"*\")")
        .doesNotContain("outside the process tree");
  }

  @Test
  void outcomeKeepsTheFailedDestroyClauseBehindManyListeners() throws Exception {
    List<String> reported = reportsOfOneFailedDestroyAmongManyListeners();

    assertThat(reported.subList(0, 2))
        .allSatisfy(line -> assertThat(line.length())
            .isLessThan(SessionOutbox.LINE_LENGTH));
    assertThat(reported.get(0))
        .contains("is bound to a non-loopback address", "so this is enforced independently", "and 392 more");
    assertThat(reported.get(1))
        .contains("Destroying the process tree of pid=" + listener.pid() + " failed, so that tree may still be running",
            "the tree could not be walked", "pid 100000", "and 392 more");
  }

  @Test
  void afterTheDestroyLineKeepsItsVerdictBehindManyListeners() throws Exception {
    List<String> reported = reportsOfOneFailedDestroyAmongManyListeners();

    assertThat(reported.get(2))
        .hasSizeLessThan(SessionOutbox.LINE_LENGTH)
        .contains("the destroy failed, so the process tree may still hold it", "and 392 more");
  }

  private List<String> reportsOfOneFailedDestroyAmongManyListeners() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> reported = new CopyOnWriteArrayList<>();
    List<PortListener> many = IntStream.range(0, 400)
        .mapToObj(_ -> new PortListener("*"))
        .toList();
    List<Long> users = LongStream.range(0, 400)
        .map(user -> 100_000 + user)
        .boxed()
        .toList();
    PortListeners crowded = new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return many;
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) {
        return users;
      }
    };
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {});

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, () -> {
      throw new IllegalStateException("the tree could not be walked");
    }, reported::add, crowded, SHORT_POLL, Duration.ofSeconds(30))) {
      awaitReports(reported, 3);
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }
    return reported;
  }

  @Test
  void blindTimeEndLineSaysItsTimeCountsFromTheFirstFailedQuery() throws Exception {
    int port = freePort();
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    AtomicLong firstFailedAt = new AtomicLong();
    List<String> reported = new CopyOnWriteArrayList<>();
    PortListeners failingAtFirst = askedPort -> {
      long now = System.nanoTime();
      firstFailedAt.compareAndSet(0, now);
      if (now - firstFailedAt.get() < TimeUnit.MILLISECONDS.toNanos(600)) {
        throw new IOException("the query failed for now");
      }
      return List.of();
    };

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
        reported::add, failingAtFirst, SHORT_POLL, Duration.ofSeconds(30))) {
      awaitReports(reported, 2);
    }

    Pattern endOfBlindTime = Pattern.compile("answers again about port " + port + ", (\\d+) ms after its first failed query\\.");
    assertThat(reported.get(1))
        .containsPattern(endOfBlindTime);
    Matcher line = endOfBlindTime.matcher(reported.get(1));
    line.find();
    assertThat(Long.parseLong(line.group(1)))
        .isGreaterThanOrEqualTo(500);
  }

  @Test
  void connectionToLoopbackListenerIsNoListener() throws Exception {
    int port = freePort();
    listener = listening("127.0.0.1", port);
    List<String> reported = new CopyOnWriteArrayList<>();

    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), port);
        SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.start(listener, port, listener::destroyForcibly,
            reported::add, TestHostTools.netstat(DEFAULTS), DEFAULTS)) {
      assertThat(listener.waitFor(DEFAULTS.bindGuardPollInterval()
          .multipliedBy(4)
          .toMillis(), TimeUnit.MILLISECONDS))
          .isFalse();
      assertThat(client.isConnected())
          .isTrue();
    }

    assertThat(reported)
        .isEmpty();
  }

  private static Path fakeNetstat(Path directory, String body) throws IOException {
    Path netstat = directory.resolve("netstat");
    Files.writeString(netstat, "#!/bin/sh\n[ \"$1\" = " + FIRST_EXEC + " ] && exit 0\n" + body);
    Files.setPosixFilePermissions(netstat, PosixFilePermissions.fromString("rwx------"));
    TestProcesses.run(List.of(netstat.toString(), FIRST_EXEC));
    return netstat;
  }

  private static void awaitThroughInterrupts(CountDownLatch latch) {
    boolean interrupted = false;
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitQuietly(CountDownLatch latch, Duration limit) {
    try {
      latch.await(limit.toNanos(), TimeUnit.NANOSECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitAtLeast(AtomicInteger counted, int count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (counted.get() < count && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
  }

  private static void awaitAtLeast(List<?> counted, int count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (counted.size() < count && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
  }

  private static void awaitReports(List<String> reported, int count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (reported.size() < count && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    assertThat(reported.size())
        .isGreaterThanOrEqualTo(count);
  }

  private static boolean goneWithin(long pid) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (ProcessHandle.of(pid)
        .filter(ProcessHandle::isAlive)
        .isPresent() && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    return ProcessHandle.of(pid)
        .filter(ProcessHandle::isAlive)
        .isEmpty();
  }

  private static String firstLineOf(Process process) throws IOException {
    return new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII))
        .readLine();
  }

  private static long pidIn(String listening) {
    assertThat(listening)
        .startsWith("listening ");
    return Long.parseLong(listening.substring("listening ".length()));
  }

  private static Process listeningOnEach(int port, String first, String second) throws IOException {
    String listen = "IO::Socket::INET->new(LocalAddr => $ARGV[%d], LocalPort => $ARGV[2], Listen => 1, ReuseAddr => 1)"
        + " or die qq(bind: $!\\n);";
    Process process = TestProcesses.start(List.of("/usr/bin/perl", "-MIO::Socket::INET", "-e",
        "$| = 1; my $a = " + listen.formatted(0) + " my $b = " + listen.formatted(1) + " print qq(listening\\n); sleep 30",
        first, second, String.valueOf(port)));
    BufferedReader output = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII));
    assertThat(output.readLine())
        .isEqualTo("listening");
    return process;
  }

  private static PortListeners heldOnTheLastUsers(CountDownLatch judged, CountDownLatch release) {
    return new PortListeners() {
      @Override
      public List<PortListener> listeningOn(int askedPort) {
        return List.of(new PortListener("*"));
      }

      @Override
      public List<Long> lastUsersOf(int askedPort) throws InterruptedException {
        judged.countDown();
        release.await();
        return List.of();
      }
    };
  }

  private static void spin(Duration duration) {
    long until = System.nanoTime() + duration.toNanos();
    while (System.nanoTime() - until < 0) {
      Thread.onSpinWait();
    }
  }

  private static int freePort() throws IOException {
    try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      return probe.getLocalPort();
    }
  }

  private static Process listening(String address, int port) throws IOException {
    Process process = TestProcesses.start(List.of("/usr/bin/perl", "-MIO::Socket::INET", "-e",
        "$| = 1; my $socket = IO::Socket::INET->new(LocalAddr => $ARGV[0], LocalPort => $ARGV[1], Listen => 1, ReuseAddr => 1)"
            + " or die qq(bind: $!\\n); print qq(listening\\n); sleep 30", address, String.valueOf(port)));
    BufferedReader output = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII));
    assertThat(output.readLine())
        .isEqualTo("listening");
    return process;
  }
}
