package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.function.Predicate;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SandboxControlPlaneBindGuardEnforcementTest {

  private static final SandboxTimeouts DEFAULTS = SandboxTimeouts.defaults();

  private static final String LISTEN =
      "$| = 1; my @sockets; for my $address (@ARGV[1 .. $#ARGV - 1]) { push @sockets, IO::Socket::INET->new("
          + "LocalAddr => $address, LocalPort => $ARGV[0], Listen => 1, ReuseAddr => 1, ReusePort => 1)"
          + " or die qq(bind $address: $!\\n) } print qq(listening $$\\n); sleep 300";
  private static final int SOCKET_TABLE_HOLDERS = 11;
  private static final int PEER_TIMEOUT_MILLIS = 2_000;
  private static final int CLOSES_DURING_THE_ACT = 40;
  private static final String LEAVE_THE_TREE =
      "my $first = fork; if ($first) { sleep 300; exit 0 } POSIX::setsid(); POSIX::_exit(0) if fork; ";

  @Test
  void listenerOnTheWildcardFromInsideTheSandboxCostsTheProcess(@TempDir Path scratch) throws Exception {
    try (GuardedPayload guarded = launch(scratch, listening("exec ", "", "0.0.0.0"), message -> {})) {
      assertThat(guarded.logHasListening())
          .isTrue();
      assertThat(guarded.goneWithinTheGuardsLimit())
          .isTrue();
      List<String> reported = guarded.reportedThroughWhatStillListens();
      int decision = firstIndex(reported, message -> message.contains("is bound to a non-loopback address")
          && message.contains("Listening outside loopback: (wildcard address \"*\")"));
      int cleanup = firstIndex(reported, message -> message.startsWith("macOS session cleanup scans="));
      int acted = firstIndex(reported, message -> message.startsWith("control-plane bind guard acted on port")
          && message.contains("last user of this socket was pid " + guarded.process()
              .pid()));
      assertThat(decision)
          .isNotNegative()
          .isLessThan(cleanup);
      assertThat(cleanup)
          .isLessThan(acted);
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void listenerOnLoopbackFromInsideTheSandboxRunsOn(@TempDir Path scratch) throws Exception {
    try (GuardedPayload guarded = launch(scratch, listening("exec ", "", "127.0.0.1"), message -> {})) {
      assertThat(guarded.logHasListening())
          .isTrue();
      assertThat(guarded.goneWithinTheGuardsLimit())
          .isFalse();
      assertThat(guarded.reported())
          .noneMatch(message -> message.contains("non-loopback"));
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void childListeningOnTheWildcardFromInsideTheSandboxCostsTheWholeTree(@TempDir Path scratch) throws Exception {
    try (GuardedPayload guarded = launch(scratch, listening("", " & wait", "0.0.0.0"), message -> {})) {
      assertThat(guarded.logHasListening())
          .isTrue();
      assertThat(guarded.goneWithinTheGuardsLimit())
          .isTrue();
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void secondListenerOnTheWildcardFromInsideTheSandboxCostsTheProcess(@TempDir Path scratch) throws Exception {
    try (GuardedPayload guarded = launch(scratch, listening("exec ", "", "127.0.0.1 0.0.0.0"), message -> {})) {
      assertThat(guarded.logHasListening())
          .isTrue();
      assertThat(guarded.goneWithinTheGuardsLimit())
          .isTrue();
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void listenerThatLeftTheTreeFromInsideTheSandboxIsNamedAndTheTreeIsDestroyed(@TempDir Path scratch) throws Exception {
    try (GuardedPayload guarded = launch(scratch, "exec /usr/bin/perl -MIO::Socket::INET -MPOSIX -e '" + LEAVE_THE_TREE + LISTEN
        + "' \"$PORT\" 0.0.0.0 TOKEN", message -> {})) {
      assertThat(guarded.logHasListening())
          .isTrue();
      assertThat(guarded.processAliveAfterTheGuardsLimit())
          .isFalse();
      long left = guarded.pidInTheLog();
      List<String> reported = guarded.reportedThroughWhatStillListens();
      boolean leftAlive = ProcessHandle.of(left)
          .map(ProcessHandle::isAlive)
          .orElse(false);
      ProcessHandle.of(left)
          .ifPresent(ProcessHandle::destroyForcibly);
      assertThat(reported)
          .anyMatch(message -> message.contains("last user of this socket was pid " + left));
      assertThat(reported)
          .anyMatch(message -> message.contains("after the destroy: nothing listens outside loopback"));
      assertThat(leftAlive)
          .isFalse();
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void consumerFailingOnTheViolationReportStillCostsTheProcessAndCloseIsClean(@TempDir Path scratch) throws Exception {
    Consumer<String> refusing = message -> {
      if (message.contains("non-loopback")) {
        throw new IllegalStateException("report refused");
      }
    };
    try (GuardedPayload guarded = launch(scratch, listening("exec ", "", "0.0.0.0"), refusing)) {
      assertThat(guarded.goneWithinTheGuardsLimit())
          .isTrue();
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void listenerHeldOnlyInUnixSocketMessageFromInsideTheSandboxCostsTheProcess(@TempDir Path scratch) throws Exception {
    String script = "exec /usr/bin/perl -e '" + SandboxControlPlaneBindGuardRealQueryTest.HOLD_IT_ONLY_IN_A_MESSAGE + "' \"$PORT\" TOKEN";
    try (GuardedPayload guarded = launch(scratch, script, message -> {})) {
      assertThat(guarded.logHasListening())
          .isTrue();
      assertThat(guarded.goneWithinTheGuardsLimit())
          .isTrue();
      guarded.closeLeavesNothing();
    }
  }

  @Test
  void listenerOfAnotherUserOnThePortRefusesTheLaunchNamingItAndStaysRunning(@TempDir Path scratch) throws Exception {
    int port = SandboxedPayloadRows.freePort();
    Process root = TestProcesses.start(List.of("/usr/bin/sudo", "-n", "/usr/bin/perl", "-MIO::Socket::INET", "-e",
        "alarm 30; $| = 1; my $socket = IO::Socket::INET->new(LocalAddr => qq(0.0.0.0), LocalPort => $ARGV[0], Listen => 1,"
            + " ReuseAddr => 1) or die qq(bind: $!\\n); print qq(listening\\n);"
            + " while (my $c = $socket->accept) { print $c qq(peer\\n); close $c } sleep 15", String.valueOf(port)));
    try {
      assertThat(new BufferedReader(new InputStreamReader(root.getInputStream(), StandardCharsets.US_ASCII))
          .readLine())
          .isEqualTo("listening");

      Throwable refused = catchThrowable(() -> launchOnPort(scratch, port, "exec /bin/sleep 300 TOKEN", message -> {}));
      String peerAfterTheRefusal = peerLine(port);

      assertThat(refused)
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> {
            assertThat(held.port())
                .isEqualTo(port);
            assertThat(held.holder())
                .isEqualTo("another uid or another program");
          });
      assertThat(root.isAlive())
          .isTrue();
      assertThat(peerAfterTheRefusal)
          .isEqualTo("peer");
    } finally {
      if (root.pid() > 1) {
        root.destroy();
        root.waitFor(10, TimeUnit.SECONDS);
      }
    }
  }

  @Test
  void reportsOfTheDestroyArriveBeforeCloseRightAfterItReturnsAndBeforeTheProxyStops(@TempDir Path scratch) throws Exception {
    for (int run = 0; run < 5; run++) {
      AtomicBoolean closeReturned = new AtomicBoolean();
      List<String> afterTheClose = new CopyOnWriteArrayList<>();
      try (GuardedPayload guarded = launch(Files.createDirectories(scratch.resolve("close-" + run)),
          "exec /usr/bin/perl -MIO::Socket::INET -MPOSIX -e '" + LEAVE_THE_TREE + LISTEN + "' \"$PORT\" 0.0.0.0 TOKEN", message -> {
            if (closeReturned.get()) {
              afterTheClose.add(message);
            }
          })) {
        assertThat(guarded.logHasListening())
            .isTrue();
        final long left = guarded.pidInTheLog();
        assertThat(guarded.process()
            .waitFor(Duration.ofSeconds(10)))
            .isTrue();

        guarded.process()
            .close();
        closeReturned.set(true);
        List<String> byTheClose = List.copyOf(guarded.reported());
        ProcessHandle.of(left)
            .ifPresent(ProcessHandle::destroyForcibly);
        SandboxedPayloadRows.pause(Duration.ofSeconds(1));
        List<String> fromTheProxyStop = byTheClose.subList(byTheClose.indexOf(byTheClose.stream()
            .filter(message -> message.startsWith("proxy stopped"))
            .findFirst()
            .orElseThrow()), byTheClose.size());

        assertThat(byTheClose)
            .anyMatch(message -> message.contains("after the destroy: nothing listens outside loopback"));
        assertThat(fromTheProxyStop)
            .noneMatch(message -> message.startsWith("control-plane"));
        assertThat(afterTheClose)
            .isEmpty();
      }
    }
  }

  @Test
  void closeDuringTheGuardsActKillsThePayloadBeforeItHandlesAnyTerm(@TempDir Path scratchParameter) throws Exception {
    Path scratch = scratchParameter.toRealPath();
    List<String> termed = new ArrayList<>();
    int handlerSeen = 0;
    for (int run = 0; run < CLOSES_DURING_THE_ACT; run++) {
      int port = SandboxedPayloadRows.freePort();
      String token = SandboxedPayloadRows.token();
      SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "act-" + run, List.of("/bin/sh", "-c",
          "PORT=" + port + "; exec /usr/bin/perl -MIO::Socket::INET -e '$| = 1; $SIG{TERM} = sub { print qq(term\\n); exit 0 }; "
              + "print qq(handler\\n); " + LISTEN + "' \"$PORT\" 0.0.0.0 " + token), port);
      CountDownLatch acting = new CountDownLatch(1);
      CountDownLatch closing = new CountDownLatch(1);
      List<String> reported = new CopyOnWriteArrayList<>();
      SandboxedProcess process = TestHostTools.trustedMacOsLauncher(reported::add,
          heldInTheLastUserQuery(acting, closing))
          .launch(request);
      try {
        assertThat(acting.await(20, TimeUnit.SECONDS))
            .isTrue();
        Thread release = Thread.ofPlatform()
            .daemon()
            .start(() -> {
              SandboxedPayloadRows.pause(Duration.ofMillis(50));
              closing.countDown();
            });
        process.close();
        release.join(Duration.ofSeconds(5));
      } finally {
        closing.countDown();
        SandboxedPayloadRows.destroyEachListed(SandboxedPayloadRows.carrying(token));
      }
      List<String> lines = Files.readAllLines(request.logFile()
          .toPath());
      handlerSeen += lines.contains("handler") ? 1 : 0;
      if (lines.contains("term")) {
        termed.add("close " + run + " " + lines + " " + reported);
      }
      assertThat(SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT))
          .isEmpty();
      assertThat(reported)
          .anyMatch(message -> message.contains("Destroying the process tree of pid=") || message.contains("destroyed the process tree"));
    }
    System.out.println("OBSERVED closes during the guard's act " + CLOSES_DURING_THE_ACT + ", the TERM handler installed in "
        + handlerSeen + ", a TERM handled in " + termed.size());

    assertThat(handlerSeen)
        .isEqualTo(CLOSES_DURING_THE_ACT);
    assertThat(termed)
        .isEmpty();
  }

  private static SeatbeltLaunchHost heldInTheLastUserQuery(CountDownLatch acting, CountDownLatch closing) {
    KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
    return new SeatbeltLaunchHost() {
      @Override
      public void refuseWhereForbidden(Path sandboxExec) {
        kernel.refuseWhereForbidden(sandboxExec);
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
          LongConsumer enrollRoot) {
        return kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
      }

      @Override
      public PortListeners portListeners(SandboxTimeouts timeouts, Path netstatPath) {
        PortListeners netstat = kernel.portListeners(timeouts, netstatPath);
        return new PortListeners() {
          @Override
          public List<PortListener> listeningOn(int port) throws IOException, InterruptedException {
            return netstat.listeningOn(port);
          }

          @Override
          public List<Long> lastUsersOf(int port) throws IOException, InterruptedException {
            acting.countDown();
            closing.await();
            return netstat.lastUsersOf(port);
          }
        };
      }
    };
  }

  @Test
  @Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void guardsOwnCloseWithConsumerBlockedThroughTheActEndsAfterItsThirdQueryAndWithinTheCloseWait(@TempDir Path scratch) throws Exception {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    long marginMillis = LateWake.TIMER_MARGIN.toMillis();
    long closeWaitMillis = timeouts.effectiveBindGuardCloseWait()
        .toMillis();
    List<String> runs = new ArrayList<>();
    List<String> outside = new ArrayList<>();
    for (int run = 0; run < 5; run++) {
      int port = SandboxedPayloadRows.freePort();
      Process payload = TestProcesses.start(List.of("/usr/bin/perl", "-MIO::Socket::INET", "-e",
          "my $s = IO::Socket::INET->new(LocalAddr => q(0.0.0.0), LocalPort => $ARGV[0], Listen => 1, ReuseAddr => 1) or die; sleep 60",
          String.valueOf(port)));
      CountDownLatch blocked = new CountDownLatch(1);
      CountDownLatch release = new CountDownLatch(1);
      AtomicBoolean consumerReturned = new AtomicBoolean();
      AtomicLong destroyed = new AtomicLong();
      AtomicLong verdictsAtTheDestroy = new AtomicLong();
      QueryExits queries = QueryExits.around(TestHostTools.NETSTAT, scratch.resolve("run-" + run));
      SessionBindGuard guard = SessionBindGuard.start(payload, port, () -> {
        destroyed.compareAndSet(0, System.nanoTime());
        verdictsAtTheDestroy.set(queries.verdictsEnded());
        payload.destroyForcibly();
      }, message -> {
        blocked.countDown();
        try {
          release.await();
        } catch (InterruptedException _) {
          Thread.currentThread()
              .interrupt();
        }
        consumerReturned.set(true);
      }, new NetstatPortListeners(queries.command(), timeouts.bindGuardQueryTimeout()), timeouts);
      try {
        assertThat(blocked.await(10, TimeUnit.SECONDS))
            .isTrue();
        long closing = System.nanoTime();
        guard.closeTheGuardAlone();
        long returned = System.nanoTime();
        boolean stillBlocked = !consumerReturned.get();
        long verdictsSinceTheDestroy = queries.verdictsEnded() - verdictsAtTheDestroy.get();
        String row = "run " + run + " closeToDestroyMs=" + millis(destroyed.get() - closing) + " closeMs=" + millis(returned - closing)
            + " consumerStillBlocked=" + stillBlocked + " verdictsSinceTheDestroy=" + verdictsSinceTheDestroy;
        runs.add(row);
        if (!stillBlocked || destroyed.get() == 0 || verdictsSinceTheDestroy != 1
            || millis(returned - closing) > closeWaitMillis + marginMillis) {
          outside.add(row);
        }
      } finally {
        release.countDown();
        guard.close();
        payload.destroyForcibly();
      }
    }
    System.out.println("OBSERVED " + runs);

    assertThat(outside)
        .isEmpty();
  }

  private static long millis(long nanos) {
    return Duration.ofNanos(nanos)
        .toMillis();
  }

  @Test
  void socketTableFilledToItsCeilingLeavesTheQueryAnsweringInsideItsTimeout() throws Exception {
    int port = SandboxedPayloadRows.freePort();
    List<Process> holders = new ArrayList<>();
    try {
      holders.add(TestProcesses.start(List.of("/usr/bin/perl", "-MIO::Socket::INET", "-e",
          "$| = 1; my $socket = IO::Socket::INET->new(LocalAddr => qq(0.0.0.0), LocalPort => $ARGV[0], Listen => 1, ReuseAddr => 1)"
              + " or die qq(bind: $!\\n); print qq(holding\\n); sleep 60", String.valueOf(port))));
      for (int holder = 0; holder < SOCKET_TABLE_HOLDERS; holder++) {
        holders.add(TestProcesses.start(List.of("/bin/sh", "-c", "ulimit -n 6000; exec /usr/bin/perl -MSocket -e \"$0\"",
            "$| = 1; my @kept; my $refused = qq(none); for (1 .. 5900) { socket(my $s, AF_INET, SOCK_STREAM, 0)"
                + " or do { $refused = qq($!); last }; push @kept, $s; } print qq(holding refused=$refused\\n); sleep 60")));
      }
      List<String> held = new ArrayList<>();
      for (Process holder : holders) {
        held.add(new BufferedReader(new InputStreamReader(holder.getInputStream(), StandardCharsets.US_ASCII))
            .readLine());
      }

      System.out.println("[socket table control] " + held);
      assertThat(held)
          .allSatisfy(line -> assertThat(line)
              .startsWith("holding"));
      assumeFalse(held.stream()
          .noneMatch(line -> line.contains("refused=No buffer space available"))
          && held.stream()
              .anyMatch(line -> line.contains("refused=Too many open files")),
          "Outside socket-table control reached the machine file limit before the socket ceiling: " + held);
      assertThat(held)
          .anySatisfy(line -> assertThat(line)
              .contains("refused=No buffer space available"));
      assertThat(catchThrowable(SandboxedPayloadRows::freePort))
          .isInstanceOf(SocketException.class);
      assertThat(TestHostTools.netstat(DEFAULTS).listeningOn(port))
          .containsExactly(new PortListener("*"));
    } finally {
      holders.forEach(Process::destroyForcibly);
      for (Process holder : holders) {
        assertThat(holder.waitFor(SandboxedPayloadRows.GONE_LIMIT.toMillis(), TimeUnit.MILLISECONDS))
            .isTrue();
      }
      awaitTheSocketTableFreed();
    }
  }

  private static void awaitTheSocketTableFreed() throws IOException {
    long deadline = System.nanoTime() + SandboxedPayloadRows.GONE_LIMIT.toNanos();
    while (true) {
      try {
        SandboxedPayloadRows.freePort();
        return;
      } catch (SocketException full) {
        if (System.nanoTime() > deadline) {
          throw full;
        }
        SandboxedPayloadRows.pause(Duration.ofMillis(50));
      }
    }
  }

  private static String listening(String before, String after, String addresses) {
    return before + "/usr/bin/perl -MIO::Socket::INET -e '" + LISTEN + "' \"$PORT\" " + addresses + " TOKEN" + after;
  }

  private static int firstIndex(List<String> reported, Predicate<String> line) {
    return IntStream.range(0, reported.size())
        .filter(index -> line.test(reported.get(index)))
        .findFirst()
        .orElse(-1);
  }

  private static GuardedPayload launch(Path scratch, String script, Consumer<String> consumer) throws IOException {
    return launchOnPort(scratch, SandboxedPayloadRows.freePort(), script, consumer);
  }

  private static String peerLine(int port) {
    try (Socket socket = new Socket()) {
      socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), PEER_TIMEOUT_MILLIS);
      socket.setSoTimeout(PEER_TIMEOUT_MILLIS);
      String line = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
          .readLine();
      return String.valueOf(line);
    } catch (IOException refused) {
      return "refused " + refused;
    }
  }

  private static GuardedPayload launchOnPort(Path scratchParameter, int port, String script, Consumer<String> consumer) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String token = SandboxedPayloadRows.token();
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root",
        List.of("/bin/sh", "-c", "PORT=" + port + "; " + script.replace("TOKEN", token)), port);
    List<String> reported = new CopyOnWriteArrayList<>();
    List<String> profiles = SandboxedPayloadRows.profiles();
    List<String> listeners = ListeningPorts.ofThisJvm();
    SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      reported.add(message);
      consumer.accept(message);
    })
        .launch(request);
    return new GuardedPayload(process, scratch.resolve("root.log"), token, reported, profiles, listeners);
  }
}
