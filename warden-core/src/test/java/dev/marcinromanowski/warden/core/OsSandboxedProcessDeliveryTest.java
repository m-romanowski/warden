package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.SandboxedProcessLauncher;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessDeliveryTest {

  private static final Duration DEADLOCK = Duration.ofSeconds(20);
  private static final SandboxTimeouts QUICK = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(200));

  @TempDir
  Path scratch;

  @Test
  void releaseWorkNeverCallsTheConsumersProcess() throws Exception {
    AtomicReference<ConsumersBackend> backend = new AtomicReference<>();
    MacOsSessionProcess session = ProtocolMonitorFixture.embedded(scratch.toRealPath(), "embedded-release", started -> {
      backend.set(new ConsumersBackend(started));
      return backend.get();
    });
    SandboxedProcess launched = launched(session, _ -> {});
    backend.get()
        .blockFromNowOn();
    try {
      boolean destroyReturned = Thread.ofPlatform()
          .daemon()
          .start(() -> catchThrowable(launched::destroyForcibly))
          .join(DEADLOCK);
      boolean closeReturned = Thread.ofPlatform()
          .daemon()
          .start(() -> catchThrowable(launched::close))
          .join(DEADLOCK);

      assertThat(destroyReturned)
          .isTrue();
      assertThat(closeReturned)
          .isTrue();
      assertThat(backend.get()
          .calls())
          .isEmpty();
    } finally {
      backend.get()
          .unblock();
      session.destroyForcibly();
      session.finish();
    }
  }

  @Test
  void consumersOwnIsAliveStillReachesTheDelegate() throws Exception {
    AtomicReference<ConsumersBackend> backend = new AtomicReference<>();
    MacOsSessionProcess session = ProtocolMonitorFixture.embedded(scratch.toRealPath(), "embedded-release", started -> {
      backend.set(new ConsumersBackend(started));
      return backend.get();
    });
    SandboxedProcess launched = launched(session, _ -> {});
    backend.get()
        .recordFromNowOn();
    try {
      launched.isAlive();
      launched.exitCode();
      launched.waitFor(Duration.ofMillis(1));

      assertThat(backend.get()
          .calls())
          .containsExactly("isAlive", "isAlive", "waitFor");
    } finally {
      catchThrowable(launched::close);
    }
  }

  @Test
  void embeddedDelegateThatJoinsDestroyWhoseSinkClosesDoesNotDeadlock() throws Exception {
    AtomicReference<ConsumersBackend> backend = new AtomicReference<>();
    AtomicReference<SandboxedProcess> self = new AtomicReference<>();
    List<String> closedFromTheSink = new CopyOnWriteArrayList<>();
    MacOsSessionProcess session = ProtocolMonitorFixture.embedded(scratch.toRealPath(), "embedded-release", started -> {
      backend.set(new ConsumersBackend(started));
      return backend.get();
    });
    SandboxedProcess launched = launched(session, line -> {
      if (line.startsWith("macOS session cleanup") && closedFromTheSink.isEmpty()) {
        closedFromTheSink.add(line);
        catchThrowable(self.get()::close);
      }
    });
    self.set(launched);
    backend.get()
        .onIsAlive(() -> {
          try {
            Thread.ofPlatform()
                .start(() -> catchThrowable(launched::destroyForcibly))
                .join();
          } catch (InterruptedException _) {
            Thread.currentThread()
                .interrupt();
          }
        });
    try {
      boolean closeReturned = Thread.ofPlatform()
          .daemon()
          .start(() -> catchThrowable(launched::close))
          .join(DEADLOCK);

      assertThat(closeReturned)
          .isTrue();
    } finally {
      backend.get()
          .onIsAlive(() -> {});
      session.destroyForcibly();
      session.finish();
    }
  }

  @Test
  void destroyForciblyDuringTheClosesWorkReturnsAndItsLinesArriveInOrderLater() throws Exception {
    List<String> delivered = new CopyOnWriteArrayList<>();
    SessionOutbox outbox = SessionOutbox.handedOver(delivered::add, QUICK);
    Consumer<String> events = outbox.sink(LineClass.EVENT);
    CountDownLatch closeHeld = new CountDownLatch(1);
    CountDownLatch closeMayGoOn = new CountDownLatch(1);
    AtomicBoolean held = new AtomicBoolean();
    OsSandboxedProcess process = unguarded(new ScriptedProcess(() -> {
      if (Thread.currentThread()
          .getName()
          .equals("close") && held.compareAndSet(false, true)) {
        events.accept("the close's own line");
        closeHeld.countDown();
        OutboxRig.await(closeMayGoOn);
      }
      return true;
    }, Stream::empty, () -> events.accept("the forced destroy's own line")), outbox);
    final Thread close = OutboxRig.started("close", process::close);
    OutboxRig.await(closeHeld);

    Thread destroy = OutboxRig.started("destroy", process::destroyForcibly);
    boolean returnedDuringTheClose = destroy.join(OutboxRig.D);
    final List<String> beforeTheCloseWentOn = List.copyOf(delivered);
    closeMayGoOn.countDown();

    assertThat(returnedDuringTheClose)
        .isTrue();
    assertThat(beforeTheCloseWentOn)
        .doesNotContain("the close's own line", "the forced destroy's own line");
    assertThat(OutboxRig.joined(close))
        .isTrue();
    assertThat(delivered)
        .containsSubsequence("the close's own line", "the forced destroy's own line");
  }

  @Test
  void destroyForciblyThatMeetsTheDrainerBetweenTwoLinesThrowsTheFailureOnItsOwnLine() throws Exception {
    IllegalStateException refused = new IllegalStateException("the consumer refused the forced destroy's own line");
    OutboxRig rig = new OutboxRig();
    CountDownLatch betweenTheLines = new CountDownLatch(1);
    CountDownLatch drainerMayGoOn = new CountDownLatch(1);
    rig.onReturn.put("backlog 1", () -> {
      betweenTheLines.countDown();
      OutboxRig.await(drainerMayGoOn);
    });
    rig.failOn("the forced destroy's own line", refused);
    Consumer<String> events = rig.outbox.sink(LineClass.EVENT);
    OsSandboxedProcess process = unguarded(new ScriptedProcess(() -> true, Stream::empty,
        () -> events.accept("the forced destroy's own line")), rig.outbox);
    rig.outbox.handOver();
    OutboxRig.started("guard", () -> {
      rig.event("backlog 1");
      rig.event("backlog 2");
    })
        .join(DEADLOCK);
    OutboxRig.await(betweenTheLines);
    try {
      int waits = rig.clock.waits();
      AtomicReference<Throwable> destroyThrew = new AtomicReference<>();
      Thread destroy = OutboxRig.started("destroy", () -> destroyThrew.set(catchThrowable(process::destroyForcibly)));
      rig.clock.awaitWaitsAboveOrTheEndOf(waits, destroy);
      drainerMayGoOn.countDown();

      assertThat(OutboxRig.joined(destroy))
          .isTrue();
      assertThat(destroyThrew.get())
          .isSameAs(refused);
      assertThat(rig.calls)
          .containsSubsequence("enter backlog 1 on drainer", "enter backlog 2 on destroy",
              "enter the forced destroy's own line on destroy");
      assertThat(rig.drainerHandled)
          .isEmpty();
    } finally {
      drainerMayGoOn.countDown();
      OutboxRig.started("close", () -> catchThrowable(process::close))
          .join(DEADLOCK);
    }
  }

  private OsSandboxedProcess unguarded(Process process, SessionOutbox outbox) throws IOException {
    Path profile = Files.createFile(scratch.toRealPath()
        .resolve("profile-" + System.nanoTime() + ".sb"));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", outbox.proxySinks(), ProxyAssembly.of(new SandboxSocketAddressResolver(), SandboxProxyServer.newServer()));
    return OsSandboxedProcess.inSession(process, TestReservations.unbudgeted(proxy), new SeatbeltSessionFiles(profile,
        Optional.empty()), Optional.empty(), outbox, QUICK, () -> _ -> List.of());
  }

  @Test
  void sinkThatClosesFromMonitorNoticeDoesNotStallTheClose() throws Exception {
    AtomicReference<MacOsSessionProcess> session = new AtomicReference<>();
    AtomicReference<Process> monitor = new AtomicReference<>();
    CountDownLatch started = new CountDownLatch(1);
    CountDownLatch closedFromTheSink = new CountDownLatch(1);
    List<Throwable> fromTheSink = new CopyOnWriteArrayList<>();
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost((_, enrollRoot) -> {
      enrollRoot.accept(TestLaunchServices.ENROLLED_ROOT);
      session.set(noticeSession(MonitorEnrollment.noticesOf(enrollRoot), monitor));
      started.countDown();
      return session.get();
    }, TestHostTools::netstat, TestLaunchServices.stubbed());
    SandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(line -> {
      if (line.equals("macOS session monitor: fixture monitor notice")) {
        OutboxRig.await(started);
        fromTheSink.add(catchThrowable(() -> session.get()
            .signalGroup("-0")));
        fromTheSink.add(catchThrowable(session.get()::finish));
        closedFromTheSink.countDown();
      }
    }, host);
    List<SandboxedProcess> launched = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest request = request();
    Thread launch = Thread.ofPlatform()
        .daemon()
        .start(() -> launched.add(launcher.launch(request)));
    try {
      assertThat(closedFromTheSink.await(DEADLOCK.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      assertThat(launch.join(DEADLOCK))
          .isTrue();
      assertThat(fromTheSink)
          .hasSize(2)
          .containsOnlyNulls();
    } finally {
      Thread.ofPlatform()
          .daemon()
          .start(() -> LaunchCleanup.runEach(
              () -> launched.forEach(SandboxedProcess::close),
              () -> Optional.ofNullable(monitor.get())
                  .ifPresent(Process::destroyForcibly)))
          .join(DEADLOCK);
    }
  }

  private MacOsSessionProcess noticeSession(Consumer<String> notices, AtomicReference<Process> monitor) {
    try {
      Path root = scratch.toRealPath();
      Path fixture = Files.createTempFile(root, "protocol-monitor", ".pl");
      try (InputStream source = getClass()
          .getResourceAsStream("/unix-sockets/protocol-monitor.pl")) {
        Files.copy(source, fixture, StandardCopyOption.REPLACE_EXISTING);
      }
      return (MacOsSessionProcess) MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
          Files.createDirectories(Files.createTempDirectory(root, "ws-notice")), Duration.ofSeconds(5), prepared -> {
            String endpoint = prepared.command()
                .get(3);
            prepared.command(List.of("/usr/bin/perl", fixture.toString(), endpoint, "notice"));
            monitor.set(TestProcesses.startBuilder(prepared));
            return monitor.get();
          }, TerminalMode.NONE, MonitorEnrollment.of(_ -> {}, notices), new MonitorReads(MacOsSessionProcess::exitReadOf,
              UnboundedWait.FROM));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  @Test
  void launchFromTheL1SinkIsRefused() throws Exception {
    MacOsSessionProcess session = ProtocolMonitorFixture.embedded(scratch.toRealPath(), "embedded-release", started -> started);
    AtomicReference<SandboxedProcessLauncher> launcher = new AtomicReference<>();
    List<Throwable> nested = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest inner = request();
    AtomicBoolean asked = new AtomicBoolean();
    launcher.set(TestHostTools.trustedMacOsLauncher(line -> {
      if (line.startsWith("proxy started") && asked.compareAndSet(false, true)) {
        nested.add(catchThrowable(() -> launcher.get()
            .launch(inner)));
      }
    }, new StubSeatbeltLaunchHost(() -> session)));
    try (SandboxedProcess launched = launcher.get()
        .launch(request())) {

      assertThat(nested)
          .singleElement()
          .isInstanceOfSatisfying(IllegalStateException.class, refused -> assertThat(refused)
              .hasMessage("warden cannot launch from a diagnostics line of a launch that still holds its claim"));
      assertThat(launched.pid())
          .isEqualTo(session.pid());
    } finally {
      session.destroyForcibly();
      session.finish();
    }
  }

  @Test
  void launchFromTheL2SinkRuns() throws Exception {
    MacOsSessionProcess first = ProtocolMonitorFixture.embedded(scratch.toRealPath(), "embedded-release", started -> started);
    MacOsSessionProcess second = ProtocolMonitorFixture.embedded(scratch.toRealPath(), "embedded-release", started -> started);
    List<MacOsSessionProcess> sessions = new CopyOnWriteArrayList<>(List.of(first, second));
    AtomicReference<SandboxedProcessLauncher> launcher = new AtomicReference<>();
    List<SandboxedProcess> nested = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest inner = request();
    AtomicBoolean asked = new AtomicBoolean();
    launcher.set(TestHostTools.trustedMacOsLauncher(line -> {
      if (line.startsWith("sandboxed process started pid=" + first.pid()) && asked.compareAndSet(false, true)) {
        nested.add(launcher.get()
            .launch(inner));
      }
    }, new StubSeatbeltLaunchHost(sessions::removeFirst)));
    try (SandboxedProcess launched = launcher.get()
        .launch(request())) {

      assertThat(nested)
          .singleElement()
          .extracting(SandboxedProcess::pid)
          .isEqualTo(second.pid());
      assertThat(launched.pid())
          .isEqualTo(first.pid());
    } finally {
      nested.forEach(SandboxedProcess::close);
      LaunchCleanup.runEach(first::destroyForcibly, second::destroyForcibly);
      first.finish();
      second.finish();
    }
  }

  private SandboxLaunchRequest request() throws IOException {
    Path root = scratch.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .timeouts(QUICK)
        .build();
  }

  private SandboxedProcess launched(MacOsSessionProcess session, Consumer<String> diagnostics) throws IOException {
    Path root = scratch.toRealPath();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .timeouts(QUICK)
        .build();
    return TestHostTools.trustedMacOsLauncher(diagnostics, new StubSeatbeltLaunchHost(() -> session))
        .launch(request);
  }
}
