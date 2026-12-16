package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.BindException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessStopFailureTest {

  private static final SandboxTimeouts QUICK = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(10))
      .withBindGuardPollInterval(Duration.ofMillis(20));
  private static final Duration GUARD_WATCH = Duration.ofMillis(400);
  private static final Duration ENDED_BY_THE_GUARD = Duration.ofSeconds(2);
  private static final List<String> HELD_ADDRESSES = List.of("::1", "::", "0.0.0.0");

  private final ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));

  @Test
  void closeWhoseStopOfaLivePayloadThrowsIsUnconfirmedAndKeepsTheProxysHoldsAndItsReservation() throws IOException {
    IllegalStateException killFailure = new IllegalStateException("the kill was refused");
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(new UndyingProcess(killFailure), proxy, reservation);

      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class)
          .hasSuppressedException(killFailure);
      assertThat(freeAddresses(proxy.port()))
          .isEmpty();
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseStopThrowsAfterTheDirectChildEndedKeepsTheHoldsWhileaDescendantLives() throws IOException {
    IllegalStateException killFailure = new IllegalStateException("the descendant's kill was refused");
    KillRefusedDescendant descendant = new KillRefusedDescendant(killFailure);
    EndsOnItsTermProcess child = new EndsOnItsTermProcess(List.of(descendant));
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = TestSessions.open(TestLaunchServices.stubbed()
              .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, descendant::isAlive)), child,
          new ReservedProxy(proxy, reservation), null, Optional.empty(), SessionOutbox.handedOver(NoOp::ignore, QUICK), QUICK,
          TestHostTools.netstatQueries(QUICK));

      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class)
          .hasSuppressedException(killFailure);
      assertThat(child.isAlive())
          .isFalse();
      assertThat(freeAddresses(proxy.port()))
          .isEmpty();
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseServerStopThrowsWithTheEndConfirmedNamesTheProxyReleasesTheHoldsAndKeepsTheReservation() throws IOException {
    AtomicBoolean stopFailed = new AtomicBoolean();
    Server stopsBadlyOnce = new Server() {
      @Override
      protected void doStop() throws Exception {
        super.doStop();
        if (stopFailed.compareAndSet(false, true)) {
          throw new IllegalStateException("the server did not stop cleanly");
        }
      }
    };
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "stop failure", NoOp::ignore, new SandboxSocketAddressResolver(), stopsBadlyOnce);
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(new ForcedStubProcess(Optional.empty(), true), proxy, reservation);

      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
              .containsExactly(SandboxResource.PROXY));
      assertThat(thrown.getSuppressed())
          .singleElement()
          .satisfies(suppressed -> assertThat(suppressed)
              .hasRootCauseMessage("the server did not stop cleanly"));
      assertThat(freeAddresses(proxy.port()))
          .containsExactlyElementsOf(HELD_ADDRESSES);
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseStopThrowsLeavesTheBindGuardRunning() throws IOException {
    AtomicInteger queries = new AtomicInteger();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = process(new UndyingProcess(new IllegalStateException("the kill was refused")), proxy, reservation,
        Optional.of(URI.create("http://127.0.0.1:9/")), () -> counting(queries));
    try {
      Throwable thrown = catchThrowable(process::close);
      final int atTheThrow = queries.get();
      sleep(GUARD_WATCH);

      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(thrown.getSuppressed())
          .extracting(Throwable::getMessage)
          .containsExactly("the kill was refused");
      assertThat(queries.get())
          .isGreaterThan(atTheThrow);
    } finally {
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void unconfirmedEndKeepsTheRestartedGuardAndTheConfirmedRerunClosesIt() throws InterruptedException {
    AtomicInteger queries = new AtomicInteger();
    AtomicBoolean running = new AtomicBoolean(true);
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    final List<LiveThread> before = WardenThreads.live();
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, running::get));
    TeardownTestSession session = guarded(services, new UndyingProcess(new IllegalStateException("the kill was refused")), proxy,
        reservation, new CopyOnWriteArrayList<>(), queries);
    RecordFlockProbe lease = null;
    try {
      lease = RecordFlockProbe.on(session.directory());
      final String duringTheSession = lease.ownerLock();
      final Throwable unconfirmed = catchThrowable(session.process()::close);
      final Optional<SandboxControlPlaneBindGuard> restarted = session.process()
          .controlPlaneBindGuard();
      final int beforeTheWatch = queries.get();
      sleep(GUARD_WATCH);
      final int afterTheWatch = queries.get();
      running.set(false);
      session.process()
          .close();
      final int atTheRerun = queries.get();
      sleep(GUARD_WATCH);

      assertThat(unconfirmed)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(restarted)
          .isPresent();
      assertThat(afterTheWatch)
          .isGreaterThan(beforeTheWatch);
      assertThat(queries.get())
          .isEqualTo(atTheRerun);
      assertThat(duringTheSession)
          .isEqualTo("held");
      assertThat(lease.ownerLock())
          .isEqualTo("free");
      assertThat(session.outbox()
          .awaitDrained(Duration.ofSeconds(10)))
          .isTrue();
      assertThat(WardenThreads.leftSince(before, Duration.ofSeconds(10)))
          .isEmpty();
    } finally {
      if (lease != null) {
        lease.close();
      }
      catchThrowable(session.process()::close);
      session.process()
          .controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void stopThatThrowsOnceWithTheEndConfirmedClosesTheRestartedGuardReleasesTheLeaseAndTearsDownTheOutbox()
      throws InterruptedException {
    AtomicInteger queries = new AtomicInteger();
    List<String> lines = new CopyOnWriteArrayList<>();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    final List<LiveThread> before = WardenThreads.live();
    TeardownTestSession session = guarded(TestLaunchServices.stubbed(), new KillRefusedOnceProcess(
        new IllegalStateException("the kill was refused"), () -> {}), proxy, reservation, lines, queries);
    RecordFlockProbe lease = null;
    try {
      lease = RecordFlockProbe.on(session.directory());
      final Optional<SandboxControlPlaneBindGuard> launchGuard = session.process()
          .controlPlaneBindGuard();
      final String duringTheSession = lease.ownerLock();
      sleep(GUARD_WATCH);
      final int beforeTheClose = queries.get();

      session.process()
          .close();
      final Optional<SandboxControlPlaneBindGuard> restarted = session.process()
          .controlPlaneBindGuard();
      final int atTheClose = queries.get();
      sleep(GUARD_WATCH);

      assertThat(lines)
          .filteredOn(line -> line.startsWith("the stop of macOS session"))
          .singleElement()
          .asString()
          .contains("failed, and its end was confirmed", "the kill was refused");
      assertThat(launchGuard)
          .isPresent();
      assertThat(beforeTheClose)
          .isPositive();
      assertThat(restarted)
          .isPresent()
          .isNotEqualTo(launchGuard);
      assertThat(queries.get())
          .isEqualTo(atTheClose);
      assertThat(duringTheSession)
          .isEqualTo("held");
      assertThat(lease.ownerLock())
          .isEqualTo("free");
      assertThat(session.outbox()
          .awaitDrained(Duration.ofSeconds(10)))
          .isTrue();
      assertThat(WardenThreads.leftSince(before, Duration.ofSeconds(10)))
          .isEmpty();
    } finally {
      if (lease != null) {
        lease.close();
      }
      catchThrowable(session.process()::close);
      session.process()
          .controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void unconfirmedRerunWhoseStopSucceedsKeepsTheRestartedGuardAndTheConfirmingCloseClosesIt() throws InterruptedException {
    AtomicInteger queries = new AtomicInteger();
    AtomicBoolean running = new AtomicBoolean(true);
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    final List<LiveThread> before = WardenThreads.live();
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, running::get));
    KillRefusedOnceProcess payload = new KillRefusedOnceProcess(new IllegalStateException("the kill was refused"), () -> {});
    TeardownTestSession session = guarded(services, payload, proxy, reservation, new CopyOnWriteArrayList<>(), queries);
    RecordFlockProbe lease = null;
    try {
      lease = RecordFlockProbe.on(session.directory());
      final String duringTheSession = lease.ownerLock();
      final Throwable first = catchThrowable(session.process()::close);
      final Optional<SandboxControlPlaneBindGuard> restarted = session.process()
          .controlPlaneBindGuard();
      final int afterTheFirstClose = queries.get();
      sleep(GUARD_WATCH);
      final int beforeTheSecondClose = queries.get();
      final Throwable second = catchThrowable(session.process()::close);
      final int afterTheSecondClose = queries.get();
      sleep(GUARD_WATCH);
      final int afterTheSecondWatch = queries.get();
      running.set(false);
      session.process()
          .close();
      final int afterTheThirdClose = queries.get();
      sleep(GUARD_WATCH);

      assertThat(first)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(first.getSuppressed())
          .extracting(Throwable::getMessage)
          .containsExactly("the kill was refused");
      assertThat(beforeTheSecondClose)
          .isGreaterThan(afterTheFirstClose);
      assertThat(second)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(second.getSuppressed())
          .isEmpty();
      assertThat(session.process()
          .isAlive())
          .isFalse();
      assertThat(session.process()
          .controlPlaneBindGuard())
          .isEqualTo(restarted);
      assertThat(afterTheSecondWatch)
          .isGreaterThan(afterTheSecondClose);
      assertThat(queries.get())
          .isEqualTo(afterTheThirdClose);
      assertThat(duringTheSession)
          .isEqualTo("held");
      assertThat(lease.ownerLock())
          .isEqualTo("free");
      assertThat(session.outbox()
          .awaitDrained(Duration.ofSeconds(10)))
          .isTrue();
      assertThat(WardenThreads.leftSince(before, Duration.ofSeconds(10)))
          .isEmpty();
    } finally {
      if (lease != null) {
        lease.close();
      }
      catchThrowable(session.process()::close);
      session.process()
          .controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void failedStopAfterThePendingGuardStoppedRunningStartsaNewGuardAndTheConfirmingCloseClosesIt() throws InterruptedException {
    AtomicInteger queries = new AtomicInteger();
    AtomicBoolean running = new AtomicBoolean(true);
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    final List<LiveThread> before = WardenThreads.live();
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, running::get));
    TeardownTestSession session = guarded(services, new UndyingProcess(new IllegalStateException("the kill was refused")), proxy,
        reservation, new CopyOnWriteArrayList<>(), queries);
    RecordFlockProbe lease = null;
    try {
      lease = RecordFlockProbe.on(session.directory());
      final Throwable first = catchThrowable(session.process()::close);
      final Optional<SandboxControlPlaneBindGuard> stopped = session.process()
          .controlPlaneBindGuard();
      stopped.ifPresent(SandboxControlPlaneBindGuard::close);
      final int afterItStopped = queries.get();
      sleep(GUARD_WATCH);
      final int beforeTheSecondClose = queries.get();
      final Throwable second = catchThrowable(session.process()::close);
      final Optional<SandboxControlPlaneBindGuard> replacement = session.process()
          .controlPlaneBindGuard();
      final int afterTheSecondClose = queries.get();
      sleep(GUARD_WATCH);
      final int afterTheSecondWatch = queries.get();
      running.set(false);
      session.process()
          .close();
      final int afterTheThirdClose = queries.get();
      sleep(GUARD_WATCH);

      assertThat(first)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(stopped)
          .isPresent();
      assertThat(beforeTheSecondClose)
          .isEqualTo(afterItStopped);
      assertThat(second)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(replacement)
          .isPresent()
          .isNotEqualTo(stopped);
      assertThat(afterTheSecondWatch)
          .isGreaterThan(afterTheSecondClose);
      assertThat(queries.get())
          .isEqualTo(afterTheThirdClose);
      assertThat(lease.ownerLock())
          .isEqualTo("free");
      assertThat(session.outbox()
          .awaitDrained(Duration.ofSeconds(10)))
          .isTrue();
      assertThat(WardenThreads.leftSince(before, Duration.ofSeconds(10)))
          .isEmpty();
    } finally {
      if (lease != null) {
        lease.close();
      }
      catchThrowable(session.process()::close);
      session.process()
          .controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void freshBindGuardEndsaPayloadThatListensOffLoopbackFromTheStopWindowAfterTheStopThrows() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    boolean ended = closeWhoseStopThrowsWhileThePayloadStartsListeningOn("*", lines);

    assertThat(ended)
        .isTrue();
    assertThat(lines)
        .anyMatch(line -> line.contains("is bound to a non-loopback address"));
  }

  @Test
  void freshBindGuardLeavesaPayloadThatListensOnLoopbackFromTheStopWindowAfterTheStopThrows() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    boolean ended = closeWhoseStopThrowsWhileThePayloadStartsListeningOn("127.0.0.1", lines);

    assertThat(ended)
        .isFalse();
    assertThat(lines)
        .noneMatch(line -> line.contains("is bound to a non-loopback address"));
  }

  private boolean closeWhoseStopThrowsWhileThePayloadStartsListeningOn(String address, List<String> lines) throws IOException {
    AtomicBoolean listening = new AtomicBoolean();
    KillRefusedOnceProcess payload = new KillRefusedOnceProcess(new IllegalStateException("the kill was refused"),
        () -> listening.set(true));
    PortListeners openedInTheStopWindow = port -> listening.get() ? List.of(new PortListener(address)) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, QUICK), QUICK,
        () -> openedInTheStopWindow);
    try {
      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(thrown.getSuppressed())
          .extracting(Throwable::getMessage)
          .containsExactly("the kill was refused");
      assertThat(listening.get())
          .isTrue();
      return endsWithin(payload, ENDED_BY_THE_GUARD);
    } finally {
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  private static boolean endsWithin(Process payload, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    while (payload.isAlive() && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return !payload.isAlive();
  }

  @Test
  void closeWhoseStopEndsThePayloadStopsTheBindGuard() throws IOException {
    AtomicInteger queries = new AtomicInteger();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = process(new ForcedStubProcess(Optional.empty(), true), proxy, reservation,
        Optional.of(URI.create("http://127.0.0.1:9/")), () -> counting(queries));
    try {
      process.close();
      int atTheClose = queries.get();
      sleep(GUARD_WATCH);

      assertThat(queries.get())
          .isEqualTo(atTheClose);
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseStopEndsThePayloadReleasesTheProxysHoldsAndItsReservation() throws IOException {
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(new ForcedStubProcess(Optional.empty(), true), proxy, reservation);

      process.close();

      assertThat(freeAddresses(proxy.port()))
          .containsExactlyElementsOf(HELD_ADDRESSES);
      assertThat(ledger.reservedDescriptors())
          .isZero();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void launchWhoseProcessCannotBeHandedOverAndWhoseTreeDestroyThrowsKeepsTheProxysHolds(@TempDir Path scratch) throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    Throwable thrown = launchWhoseHandOverFails(scratch, () -> new UndyingProcess(new IllegalStateException("the kill was refused")),
        lines);

    assertThat(thrown)
        .hasMessage("the guard cannot ask who listens");
    assertThat(freeAddresses(proxyPort(lines)))
        .isEmpty();
    assertThat(ledger.reservedDescriptors())
        .isPositive();
  }

  @Test
  void launchWhoseProcessCannotBeHandedOverAndWhoseTreeEndsReleasesTheProxysHolds(@TempDir Path scratch) throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    Throwable thrown = launchWhoseHandOverFails(scratch, () -> new ForcedStubProcess(Optional.empty(), true), lines);

    assertThat(thrown)
        .hasMessage("the guard cannot ask who listens");
    assertThat(freeAddresses(proxyPort(lines)))
        .containsExactlyElementsOf(HELD_ADDRESSES);
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  private Throwable launchWhoseHandOverFails(Path scratch, Supplier<Process> started, List<String> lines) throws IOException {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(started, timeouts -> {
      throw new IllegalStateException("the guard cannot ask who listens");
    }, TestPayloadEnds.servicesUnconfirmedWhileRunning());
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add,
        SeatbeltServiceGrants.DECIDED, host, TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ledger,
            ProxyPortHold::offLoopbackAddresses));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(scratch.toRealPath())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + freePort() + "/"))
        .build();
    return catchThrowable(() -> launcher.launch(request));
  }

  private static int freePort() throws IOException {
    try (ServerSocketChannel probe = ServerSocketChannel.open()) {
      probe.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
      InetSocketAddress bound = (InetSocketAddress) probe.getLocalAddress();
      return bound.getPort();
    }
  }

  private OsSandboxedProcess process(Process process, SandboxProxyServer proxy, ProxyReservation reservation) {
    return process(process, proxy, reservation, Optional.empty(), TestHostTools.netstatQueries(QUICK));
  }

  private OsSandboxedProcess process(Process process, SandboxProxyServer proxy, ProxyReservation reservation, Optional<URI> controlPlane,
      Supplier<PortListeners> portListeners) {
    return TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), process,
        new ReservedProxy(proxy, reservation), null, controlPlane,
        SessionOutbox.handedOver(NoOp::ignore, QUICK), QUICK,
        portListeners);
  }

  private static TeardownTestSession guarded(MacOsLaunchServices services, Process payload, SandboxProxyServer proxy,
      ProxyReservation reservation, List<String> lines, AtomicInteger queries) {
    SessionOutbox outbox = SessionOutbox.handedOver(lines::add, QUICK);
    MacOsSessionTeardown teardown = TestSessions.prepared(services, reservation, outbox, QUICK);
    OsSandboxedProcess process = TestSessions.openPrepared(teardown, payload, proxy, null,
        Optional.of(URI.create("http://127.0.0.1:9/")), outbox, QUICK, () -> counting(queries));
    return new TeardownTestSession(process, teardown, teardown.directory(), outbox);
  }

  private ProxyReservation reserve() {
    return ledger.reserve(SandboxLimits.DEFAULT_PROXY_CONNECTIONS, SandboxLimits.DEFAULT_PROXY_THREADS, ProxyFixedShare.MAC_OS, 0);
  }

  private static SandboxProxyServer startProxy() {
    return SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), "stop failure",
        NoOp::ignore);
  }

  private static PortListeners counting(AtomicInteger queries) {
    return port -> {
      queries.incrementAndGet();
      return List.of();
    };
  }

  private static int proxyPort(List<String> lines) {
    return lines.stream()
        .filter(line -> line.startsWith("proxy started port="))
        .map(line -> Integer.parseInt(line.substring("proxy started port=".length())))
        .findFirst()
        .orElseThrow();
  }

  private static List<String> freeAddresses(int port) throws IOException {
    List<String> free = new CopyOnWriteArrayList<>();
    for (String address : HELD_ADDRESSES) {
      if (bindsAt(InetAddress.getByName(address), port)) {
        free.add(address);
      }
    }
    return free;
  }

  private static boolean bindsAt(InetAddress address, int port) throws IOException {
    StandardProtocolFamily family = address instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
    try (ServerSocketChannel foreign = ServerSocketChannel.open(family)) {
      foreign.bind(new InetSocketAddress(address, port));
      return true;
    } catch (BindException held) {
      return false;
    }
  }

  private static void sleep(Duration duration) {
    try {
      Thread.sleep(duration);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
