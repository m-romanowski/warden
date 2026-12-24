package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class InterruptedReleaseTest {

  private static final Duration NO_DEARER_THAN_AN_UNINTERRUPTED_CLOSE = Duration.ofMillis(1500);

  private Path sessions;
  @TempDir
  Path scratch;
  private final List<String> reported = new CopyOnWriteArrayList<>();
  private final List<Process> started = new ArrayList<>();

  @BeforeEach
  void openTheStubSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-int-");
  }

  @AfterEach
  void removeWhatTheRowLeft() throws IOException {
    Thread.interrupted();
    started.forEach(ProcessTree::destroyTreeForcibly);
    List<Path> tree;
    try (Stream<Path> walked = Files.walk(sessions)) {
      tree = walked.sorted(Comparator.reverseOrder())
          .toList();
    }
    for (Path entry : tree) {
      Files.deleteIfExists(entry);
    }
  }

  @Test
  void proxyClosedOnAnInterruptedThreadStopsReportsAndKeepsTheStatus() throws Exception {
    final Set<String> poolsBefore = JettyPoolThreads.names();
    Server server = SandboxProxyServer.newServer();
    QueuedThreadPool pool = (QueuedThreadPool) server.getThreadPool();
    String ownPool = pool.getName() + "-";
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", reported::add, ReportedResolver.of((host, port, context, promise) -> promise.failed(new IOException("no lookup"))),
        server);
    List<Thread> ownThreads = JettyPoolThreads.liveIn(Set.of(ownPool));
    assertThat(ownThreads)
        .isNotEmpty();
    int port = proxy.port();
    Thread.currentThread()
        .interrupt();

    long begun = System.nanoTime();
    Throwable thrown = catchThrowable(proxy::close);
    final Duration took = Duration.ofNanos(System.nanoTime() - begun);

    assertThat(Thread.interrupted())
        .isTrue();
    assertThat(thrown)
        .isNull();
    assertThat(reported)
        .contains("proxy stopped port=" + port);
    assertThat(listening(port))
        .isFalse();
    Set<String> ownPools = JettyPoolThreads.startedSince(poolsBefore);
    ownPools.add(ownPool);
    JettyPoolThreads.join(ownPools, ownThreads);
    assertThat(JettyPoolThreads.liveIn(ownPools))
        .isEmpty();
    assertThat(took)
        .isLessThan(NO_DEARER_THAN_AN_UNINTERRUPTED_CLOSE);
  }

  @Test
  void interruptArrivingWhileTheServerStopsStillEndsWithTheServerStoppedAndTheStatusSet() throws Exception {
    CountDownLatch stopping = new CountDownLatch(1);
    CountDownLatch interrupted = new CountDownLatch(1);
    Server server = new Server() {
      @Override
      protected void doStop() throws Exception {
        stopping.countDown();
        interrupted.await();
        super.doStop();
      }
    };
    server.start();
    Thread closer = Thread.currentThread();
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          try {
            stopping.await();
          } catch (InterruptedException _) {
            return;
          }
          closer.interrupt();
          interrupted.countDown();
        });

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));

    assertThat(thrown)
        .isNull();
    assertThat(Thread.interrupted())
        .isTrue();
    assertThat(server.isStopped())
        .isTrue();
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void closeOnAnInterruptedThreadCompletesItsReleaseAndKeepsTheStatus(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    Process direct = sleeping();
    SandboxedProcess launched = launched(launcher, direct);
    Thread.currentThread()
        .interrupt();

    long begun = System.nanoTime();
    Throwable thrown = catchThrowable(launched::close);
    Duration took = Duration.ofNanos(System.nanoTime() - begun);

    assertThat(Thread.interrupted())
        .isTrue();
    assertThat(thrown)
        .isNull();
    assertThat(reported)
        .anyMatch(message -> message.startsWith("proxy stopped"));
    assertThat(direct.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(took)
        .isLessThan(NO_DEARER_THAN_AN_UNINTERRUPTED_CLOSE);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void seatbeltLaunchOnAnInterruptedThreadKeepsTheStatusAndLeavesNoListener() throws Exception {
    Process direct = sleeping();
    SandboxLaunchRequest request = request(SandboxTimeouts.defaults());

    launchKeepsTheStatusAndLeavesNoListener(() -> TestHostTools.trustedMacOsLauncher(reported::add,
            new StubSeatbeltLaunchHost(() -> direct))
        .launch(request));
  }

  @Test
  void bwrapLaunchOnAnInterruptedThreadKeepsTheStatusAndLeavesNoListener() throws Exception {
    Process direct = sleeping();
    SandboxLaunchRequest request = request(SandboxTimeouts.defaults());

    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(reported::add,
        new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> direct));

    launchKeepsTheStatusAndLeavesNoListener(() -> launcher.launch(request));
  }

  private static void launchKeepsTheStatusAndLeavesNoListener(ThrowingCallable launch) throws Exception {
    final List<String> listenersBefore = ListeningPorts.ofThisJvm();
    final Set<String> poolsBefore = JettyPoolThreads.names();
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(launch);

    assertThat(Thread.interrupted())
        .isTrue();
    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageNotContaining("warden.processStart=refuse");
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listenersBefore);
    Set<String> ownPools = JettyPoolThreads.startedSince(poolsBefore);
    JettyPoolThreads.join(ownPools, List.of());
    assertThat(JettyPoolThreads.liveIn(ownPools))
        .isEmpty();
  }

  private Process sleeping() throws IOException {
    Process process = TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 60 & echo forked; wait"));
    started.add(process);
    assertThat(new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII))
        .readLine())
        .isEqualTo("forked");
    return process;
  }

  private SandboxLaunchRequest request(SandboxTimeouts timeouts) throws IOException {
    Path root = scratch.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .timeouts(timeouts)
        .build();
  }

  private SandboxedProcess launched(SandboxedLauncherKind launcher, Process direct) throws IOException {
    if (launcher == SandboxedLauncherKind.MAC) {
      SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
          "test", reported::add);
      Path profile = Files.createFile(scratch.toRealPath()
          .resolve("profile-" + System.nanoTime() + ".sb"));
      return TestSessions.open(direct,
          TestReservations.unbudgeted(proxy), profile, Optional.empty(),
          SessionOutbox.handedOver(reported::add, SandboxTimeouts.defaults()), SandboxTimeouts.defaults(),
          TestHostTools.netstatQueries(SandboxTimeouts.defaults()));
    }
    return TestHostTools.trustedLauncher(reported::add,
        new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> direct))
        .launch(request(SandboxTimeouts.defaults()));
  }

  private static boolean listening(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }
}
