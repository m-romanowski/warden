package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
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
  private static final String ACTED = "control-plane bind guard acted on port";
  private static final String GUARD_THREADS = "warden-sandbox-control-plane-bind-guard";
  private static final String AFTER_THE_DESTROY = GUARD_THREADS + "-after";
  private static final String NOT_RESTARTED = "could not restart the control-plane bind guard";
  private static final Duration ENDED_BY_THE_GUARD = Duration.ofSeconds(2);
  private static final SandboxTimeouts LONG_GRACE = QUICK.withGracefulShutdown(Duration.ofSeconds(5));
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
      final Throwable failingRerun = catchThrowable(session.process()::close);
      final Optional<SandboxControlPlaneBindGuard> afterTheFailingRerun = session.process()
          .controlPlaneBindGuard();
      running.set(false);
      session.process()
          .close();
      final int atTheRerun = queries.get();
      sleep(GUARD_WATCH);

      assertThat(unconfirmed)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(restarted)
          .isPresent();
      assertThat(failingRerun)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(afterTheFailingRerun.orElseThrow())
          .isSameAs(restarted.orElseThrow());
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
      running.set(false);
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
  void stopThatThrowsOnceWithTheEndConfirmedClosesTheLaunchGuardReleasesTheLeaseAndTearsDownTheOutbox()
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
      final Optional<SandboxControlPlaneBindGuard> afterTheClose = session.process()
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
      assertThat(afterTheClose)
          .isPresent()
          .isEqualTo(launchGuard);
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
      running.set(false);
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
      running.set(false);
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
    AtomicBoolean closeReturned = new AtomicBoolean();
    AtomicInteger listenerAnswers = new AtomicInteger();
    KillRefusedOnceProcess payload = new KillRefusedOnceProcess(new IllegalStateException("the kill was refused"),
        () -> listening.set(true));
    PortListeners openedInTheStopWindowShownOnceTheCloseReturned = port -> {
      if (!closeReturned.get() || !listening.get()) {
        return List.of();
      }
      listenerAnswers.incrementAndGet();
      return List.of(new PortListener(address));
    };
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, QUICK), QUICK,
        () -> openedInTheStopWindowShownOnceTheCloseReturned);
    try {
      Throwable thrown = catchThrowable(process::close);
      closeReturned.set(true);

      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(thrown.getSuppressed())
          .extracting(Throwable::getMessage)
          .containsExactly("the kill was refused");
      assertThat(listening.get())
          .isTrue();
      assertThat(endsOrIsJudgedAgain(payload, listenerAnswers))
          .isTrue();
      return !payload.isAlive();
    } finally {
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void bindGuardEndsaPayloadThatListensOffLoopbackAfteraStopThatReturnedWithTheEndUnconfirmed() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    boolean ended = closeWhoseStopReturnsWhileThePayloadStartsListeningOn("*", lines);

    assertThat(ended)
        .isTrue();
    assertThat(lines)
        .anyMatch(line -> line.contains("is bound to a non-loopback address"));
  }

  @Test
  void bindGuardLeavesaPayloadThatListensOnLoopbackAfteraStopThatReturnedWithTheEndUnconfirmed() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    boolean ended = closeWhoseStopReturnsWhileThePayloadStartsListeningOn("127.0.0.1", lines);

    assertThat(ended)
        .isFalse();
    assertThat(lines)
        .noneMatch(line -> line.contains("is bound to a non-loopback address"));
  }

  private boolean closeWhoseStopReturnsWhileThePayloadStartsListeningOn(String address, List<String> lines) throws IOException {
    AtomicBoolean listening = new AtomicBoolean();
    AtomicBoolean closeReturned = new AtomicBoolean();
    AtomicInteger listenerAnswers = new AtomicInteger();
    ScriptedKillsProcess payload = new ScriptedKillsProcess(2, () -> {}, () -> listening.set(true));
    PortListeners shownOnceTheCloseReturned = port -> {
      if (!closeReturned.get() || !listening.get()) {
        return List.of();
      }
      listenerAnswers.incrementAndGet();
      return List.of(new PortListener(address));
    };
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, QUICK), QUICK, () -> shownOnceTheCloseReturned);
    try {
      Throwable thrown = catchThrowable(process::close);
      closeReturned.set(true);

      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class)
          .hasNoSuppressedExceptions();
      assertThat(listening.get())
          .isTrue();
      assertThat(endsOrIsJudgedAgain(payload, listenerAnswers))
          .isTrue();
      return !payload.isAlive();
    } finally {
      payload.end();
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void bindGuardEndsaPayloadThatListensOffLoopbackDuringTheGracefulWaitOfTheClose() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean listening = new AtomicBoolean();
    ScriptedKillsProcess payload = new ScriptedKillsProcess(1, () -> listening.set(true), () -> {});
    PortListeners openedAtTheTerm = port -> listening.get() ? List.of(new PortListener("*")) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, LONG_GRACE), LONG_GRACE, () -> openedAtTheTerm);
    try {
      long closing = System.nanoTime();
      Throwable thrown = catchThrowable(process::close);
      Duration closed = Duration.ofNanos(System.nanoTime() - closing);

      assertThat(thrown)
          .isNull();
      assertThat(listening.get())
          .isTrue();
      assertThat(closed)
          .isLessThan(LONG_GRACE.gracefulShutdown()
              .dividedBy(2));
      assertThat(lines)
          .anyMatch(line -> line.contains("is bound to a non-loopback address"));
    } finally {
      payload.end();
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void everyCloseThatLeavesTheEndUnconfirmedAfteraReturningStopLeavesaGuardAsking() throws InterruptedException {
    AtomicInteger queries = new AtomicInteger();
    ScriptedKillsProcess payload = new ScriptedKillsProcess(Integer.MAX_VALUE, () -> {}, () -> {});
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    TeardownTestSession session = guarded(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload, proxy, reservation,
        new CopyOnWriteArrayList<>(), queries);
    try {
      final Throwable first = catchThrowable(session.process()::close);
      final int afterTheFirstClose = queries.get();
      sleep(GUARD_WATCH);
      final int afterTheFirstWatch = queries.get();
      final Throwable second = catchThrowable(session.process()::close);
      final int afterTheSecondClose = queries.get();
      sleep(GUARD_WATCH);
      final int afterTheSecondWatch = queries.get();

      assertThat(first)
          .isInstanceOf(SandboxEndUnconfirmedException.class)
          .hasNoSuppressedExceptions();
      assertThat(afterTheFirstWatch)
          .isGreaterThan(afterTheFirstClose);
      assertThat(second)
          .isInstanceOf(SandboxEndUnconfirmedException.class)
          .hasNoSuppressedExceptions();
      assertThat(afterTheSecondWatch)
          .isGreaterThan(afterTheSecondClose);
    } finally {
      payload.end();
      catchThrowable(session.process()::close);
      session.process()
          .controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void launchThatFailsOnceThePayloadMayRunLeavesaGuardThatEndsaPayloadListeningOffLoopback(@TempDir Path scratch)
      throws IOException {
    AtomicBoolean listening = new AtomicBoolean();
    ScriptedKillsProcess payload = new ScriptedKillsProcess(2, () -> {}, () -> listening.set(true));
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost((_, enrollRoot) -> {
      enrollRoot.accept(TestLaunchServices.ENROLLED_ROOT);
      Thread.currentThread()
          .interrupt();
      return payload;
    }, timeouts -> port -> listening.get() ? List.of(new PortListener("*")) : List.of(),
        TestPayloadEnds.servicesUnconfirmedWhileRunning());
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), NoOp::ignore,
        SeatbeltServiceGrants.DECIDED, host, TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ledger,
            ProxyPortHold::offLoopbackAddresses));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(scratch.toRealPath())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + freePort() + "/"))
        .timeouts(QUICK)
        .build();
    final List<LiveThread> before = WardenThreads.live();
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request));
      Thread.interrupted();

      assertThat(thrown)
          .isInstanceOf(SandboxLaunchInterruptedException.class);
      assertThat(listening.get())
          .isTrue();
      assertThat(endsWithin(payload, ENDED_BY_THE_GUARD))
          .isTrue();
      assertThat(guardThreadsLeftSince(before))
          .isEmpty();
    } finally {
      payload.end();
    }
  }

  @Test
  void guardsOwnActThatLeavesTheEndUnconfirmedLeavesaGuardThatEndsThePayloadWhenItListensOffLoopbackAgain() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean listening = new AtomicBoolean(true);
    ScriptedKillsProcess payload = new ScriptedKillsProcess(2, () -> {}, () -> listening.set(false));
    PortListeners offLoopbackUntilTheFirstKill = port -> listening.get() ? List.of(new PortListener("*")) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, QUICK), QUICK, () -> offLoopbackUntilTheFirstKill);
    try {
      final SandboxControlPlaneBindGuard first = process.controlPlaneBindGuard()
          .orElseThrow();
      final boolean firstActed = awaitLines(lines, ACTED, 1);
      final SandboxControlPlaneBindGuard successor = process.controlPlaneBindGuard()
          .orElseThrow();
      final boolean successorAsking = successor.asking();
      final boolean aliveAfterTheFirstAct = payload.isAlive();
      listening.set(true);

      assertThat(firstActed)
          .isTrue();
      assertThat(aliveAfterTheFirstAct)
          .isTrue();
      assertThat(successor)
          .isNotSameAs(first);
      assertThat(successorAsking)
          .isTrue();
      assertThat(endsWithin(payload, ENDED_BY_THE_GUARD))
          .isTrue();
      assertThat(awaitLines(lines, ACTED, 2))
          .isTrue();
    } finally {
      payload.end();
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeAfteraGuardActedWithTheEndUnconfirmedClosesThatGuardAndKeepsItsSuccessorAsking() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    SandboxTimeouts reportLate = QUICK.withBindGuardStillListeningWait(Duration.ofSeconds(10))
        .withBindGuardCloseWait(Duration.ofMillis(500));
    AtomicBoolean listening = new AtomicBoolean(true);
    ScriptedKillsProcess payload = new ScriptedKillsProcess(Integer.MAX_VALUE, () -> {}, () -> listening.set(false));
    PortListeners offLoopbackUntilTheFirstKill = port -> listening.get() ? List.of(new PortListener("*")) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    final List<LiveThread> before = WardenThreads.live();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, reportLate), reportLate, () -> offLoopbackUntilTheFirstKill);
    try {
      final boolean acted = awaitLines(lines, ACTED, 1);
      final boolean reportPendingBeforeTheClose = awaitThreadsNamed(before, AFTER_THE_DESTROY, 1);

      Throwable thrown = catchThrowable(process::close);
      final long reportThreadsAfterTheClose = threadsNamed(before, AFTER_THE_DESTROY);

      assertThat(acted)
          .isTrue();
      assertThat(reportPendingBeforeTheClose)
          .isTrue();
      assertThat(thrown)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(reportThreadsAfterTheClose)
          .isZero();
      assertThat(process.controlPlaneBindGuard()
          .orElseThrow()
          .asking())
          .isTrue();
    } finally {
      payload.end();
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void launchWhoseHostStartThrowsAfterThePayloadBeganLeavesaGuardThatActsOnaListenerOffLoopback(@TempDir Path scratch)
      throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean listening = new AtomicBoolean();
    AtomicInteger proofs = new AtomicInteger();
    IllegalStateException hostFailure = new IllegalStateException("the monitor's OBSERVED write failed");
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost((_, enrollRoot) -> {
      enrollRoot.accept(TestLaunchServices.ENROLLED_ROOT);
      throw hostFailure;
    }, timeouts -> port -> listening.get() ? List.of(new PortListener("*")) : List.of(),
        TestLaunchServices.stubbed()
            .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, () -> opensOnTheFirstProof(proofs, listening))));
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add,
        SeatbeltServiceGrants.DECIDED, host, TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ledger,
            ProxyPortHold::offLoopbackAddresses));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(scratch.toRealPath())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + freePort() + "/"))
        .timeouts(QUICK)
        .build();
    final List<LiveThread> before = WardenThreads.live();
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request));

      final boolean listeningAfterTheLaunch = listening.get();
      final boolean forcedByaGuard = awaitAtLeast(proofs, 2);
      final boolean actLine = awaitLines(lines, ACTED, 1);
      System.out.println("host start failure leg: proofs " + proofs.get() + ", lines " + lines);

      assertThat(thrown)
          .isSameAs(hostFailure);
      assertThat(listeningAfterTheLaunch)
          .isTrue();
      assertThat(forcedByaGuard)
          .isTrue();
      assertThat(actLine)
          .isTrue();
      assertThat(guardThreadsLeftSince(before))
          .isEmpty();
    } finally {
      listening.set(false);
    }
  }

  @Test
  void guardsActWhoseForcedEndThrowsLeavesaSuccessorGuardAsking() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean listening = new AtomicBoolean(true);
    ScriptedKillsProcess payload = new ScriptedKillsProcess(Integer.MAX_VALUE, () -> {}, () -> {});
    PortListeners offLoopbackUntilTheForcedEnd = port -> listening.get() ? List.of(new PortListener("*")) : List.of();
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .payloadEnds(end -> new ThrowingForceEnd(TestPayloadEnds.unconfirmedWhileRunning(end), () -> listening.set(false),
            new IllegalStateException("the forced end failed")));
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(services, payload, new ReservedProxy(proxy, reservation), null,
        Optional.of(URI.create("http://127.0.0.1:9/")), SessionOutbox.handedOver(lines::add, QUICK), QUICK,
        () -> offLoopbackUntilTheForcedEnd);
    try {
      final SandboxControlPlaneBindGuard first = process.controlPlaneBindGuard()
          .orElseThrow();
      final boolean acted = awaitLines(lines, ACTED, 1);
      final SandboxControlPlaneBindGuard successor = successorOf(process, first);

      assertThat(acted)
          .isTrue();
      assertThat(successor)
          .isNotSameAs(first);
      assertThat(successor.asking())
          .isTrue();
    } finally {
      payload.end();
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void restartWhoseStarterThrowsWritesaLineNamingTheFailure() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean listening = new AtomicBoolean(true);
    AtomicInteger starts = new AtomicInteger();
    ScriptedKillsProcess payload = new ScriptedKillsProcess(Integer.MAX_VALUE, () -> {}, () -> listening.set(false));
    PortListeners offLoopbackUntilTheFirstKill = port -> listening.get() ? List.of(new PortListener("*")) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = TestSessions.open(TestPayloadEnds.servicesUnconfirmedWhileRunning(), payload,
        new ReservedProxy(proxy, reservation), null, Optional.of(URI.create("http://127.0.0.1:9/")),
        SessionOutbox.handedOver(lines::add, QUICK), QUICK, () -> {
          if (starts.getAndIncrement() > 0) {
            throw new IllegalStateException("the successor cannot ask who listens");
          }
          return offLoopbackUntilTheFirstKill;
        });
    try {
      final boolean acted = awaitLines(lines, ACTED, 1);
      final boolean reported = awaitLines(lines, NOT_RESTARTED, 1);
      System.out.println("restart failure lines " + lines);

      assertThat(acted)
          .isTrue();
      assertThat(reported)
          .isTrue();
      assertThat(lines)
          .filteredOn(line -> line.contains(NOT_RESTARTED))
          .singleElement()
          .satisfies(line -> assertThat(line)
              .endsWith("java.lang.IllegalStateException: the successor cannot ask who listens"));
    } finally {
      payload.end();
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void listenerOnTheControlPlanePortOnceTheMarkerClosesFindsNoGuardAskingAndNoActFollows() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean listening = new AtomicBoolean();
    List<Boolean> askingAtTheMarkerClose = new CopyOnWriteArrayList<>();
    int port = freePort();
    ClosingHoldSocketBinding binding = new ClosingHoldSocketBinding(RecordingHoldSocketBinding.asSet());
    ScriptedKillsProcess payload = new ScriptedKillsProcess(1, () -> {}, () -> {});
    PortListeners offLoopbackOnceTheMarkerCloses = listened -> listening.get() ? List.of(new PortListener("*")) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    SessionOutbox outbox = SessionOutbox.handedOver(lines::add, QUICK);
    MacOsSessionTeardown teardown = TestSessions.prepared(TestLaunchServices.stubbed(), reservation, outbox, QUICK);
    teardown.marked(ControlPlaneMarker.hold(binding, port, held -> new SandboxEstablishmentException("held " + held)));
    OsSandboxedProcess process = TestSessions.openPrepared(teardown, payload, proxy, null,
        Optional.of(URI.create("http://127.0.0.1:" + port + "/")), outbox, QUICK, () -> offLoopbackOnceTheMarkerCloses);
    binding.onClose(() -> {
      askingAtTheMarkerClose.add(teardown.guard()
          .filter(SandboxControlPlaneBindGuard::asking)
          .isPresent());
      listening.set(true);
    });
    try {
      Throwable thrown = catchThrowable(process::close);
      sleep(GUARD_WATCH);

      assertThat(thrown)
          .isNull();
      assertThat(askingAtTheMarkerClose)
          .containsExactly(false);
      assertThat(lines)
          .noneMatch(line -> line.contains(ACTED));
    } finally {
      listening.set(false);
      catchThrowable(process::close);
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  private static SandboxControlPlaneBindGuard successorOf(OsSandboxedProcess process, SandboxControlPlaneBindGuard first) {
    long deadline = System.nanoTime() + ENDED_BY_THE_GUARD.toNanos();
    while (process.controlPlaneBindGuard()
        .orElseThrow() == first && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return process.controlPlaneBindGuard()
        .orElseThrow();
  }

  private static boolean opensOnTheFirstProof(AtomicInteger proofs, AtomicBoolean listening) {
    if (proofs.getAndIncrement() > 0) {
      return false;
    }
    listening.set(true);
    return true;
  }

  private static boolean awaitAtLeast(AtomicInteger counter, int count) {
    long deadline = System.nanoTime() + ENDED_BY_THE_GUARD.toNanos();
    while (counter.get() < count && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return counter.get() >= count;
  }

  private static boolean awaitLines(List<String> lines, String marker, int count) {
    long deadline = System.nanoTime() + ENDED_BY_THE_GUARD.toNanos();
    while (linesWith(lines, marker) < count && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return linesWith(lines, marker) >= count;
  }

  private static long linesWith(List<String> lines, String marker) {
    return lines.stream()
        .filter(line -> line.contains(marker))
        .count();
  }

  private static boolean awaitThreadsNamed(List<LiveThread> before, String name, int count) {
    long deadline = System.nanoTime() + ENDED_BY_THE_GUARD.toNanos();
    while (threadsNamed(before, name) < count && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return threadsNamed(before, name) >= count;
  }

  private static List<String> guardThreadsLeftSince(List<LiveThread> before) {
    long deadline = System.nanoTime() + ENDED_BY_THE_GUARD.toNanos();
    List<String> left = guardThreadsSince(before);
    while (!left.isEmpty() && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
      left = guardThreadsSince(before);
    }
    System.out.println("warden threads left after the failed launch " + WardenThreads.since(before));
    return left;
  }

  private static List<String> guardThreadsSince(List<LiveThread> before) {
    return WardenThreads.since(before)
        .stream()
        .filter(name -> name.startsWith(GUARD_THREADS))
        .toList();
  }

  private static long threadsNamed(List<LiveThread> before, String name) {
    return WardenThreads.since(before)
        .stream()
        .filter(name::equals)
        .count();
  }

  private static boolean endsOrIsJudgedAgain(Process payload, AtomicInteger listenerAnswers) {
    long deadline = System.nanoTime() + ENDED_BY_THE_GUARD.toNanos();
    while (payload.isAlive() && listenerAnswers.get() < 2 && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return !payload.isAlive() || listenerAnswers.get() >= 2;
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
  void launchWhoseBindGuardCannotStartRefusesBeforeThePayloadStartsAndReleasesTheProxysHolds(@TempDir Path scratch) throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicInteger starts = new AtomicInteger();

    Throwable thrown = launchWhoseGuardCannotStart(scratch, () -> {
      starts.incrementAndGet();
      return new ForcedStubProcess(Optional.empty(), true);
    }, lines);

    assertThat(thrown)
        .hasMessage("the guard cannot ask who listens");
    assertThat(starts)
        .hasValue(0);
    assertThat(freeAddresses(proxyPort(lines)))
        .containsExactlyElementsOf(HELD_ADDRESSES);
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  void launchWhoseProcessCannotBeHandedOverAndWhoseTreeDestroyThrowsKeepsTheProxysHolds(@TempDir Path scratch) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean unconfirmed = new AtomicBoolean(true);
    TestShutdownHooks hooks = new TestShutdownHooks();
    try {
      Throwable thrown = launchWhoseHandOverFails(scratch, () -> new UndyingProcess(new IllegalStateException("the kill was refused")),
          lines, hooks, unconfirmed);

      assertThat(thrown)
          .isInstanceOf(SandboxLaunchInterruptedException.class);
      assertThat(freeAddresses(proxyPort(lines)))
          .isEmpty();
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      unconfirmed.set(false);
      assertThat(hooks.runEach())
          .isEmpty();
    }
  }

  @Test
  void launchWhoseProcessCannotBeHandedOverAndWhoseTreeEndsReleasesTheProxysHolds(@TempDir Path scratch) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();

    Throwable thrown = launchWhoseHandOverFails(scratch, () -> new ForcedStubProcess(Optional.empty(), true), lines,
        new TestShutdownHooks(), new AtomicBoolean());

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class);
    assertThat(freeAddresses(proxyPort(lines)))
        .containsExactlyElementsOf(HELD_ADDRESSES);
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  void failedLaunchWhoseOutboxCannotBeHandedOverThrowsTheLaunchFailureCarryingIt(@TempDir Path scratch) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicBoolean unconfirmed = new AtomicBoolean(true);
    TestShutdownHooks hooks = new TestShutdownHooks();
    IllegalStateException undelivered = new IllegalStateException("the drainer cannot start");
    OutboxSeams noDrainer = new OutboxSeams(OutboxClock.SYSTEM, drain -> {
      throw undelivered;
    }, OutboxSeams.SYSTEM.failureThreads(), _ -> {}, _ -> {}, OutboxSeams.SYSTEM.defects());
    try {
      Throwable thrown = launchWhoseHandOverFails(scratch, () -> new ForcedStubProcess(Optional.empty(), true), lines, TestLaunchServices
          .stubbed()
          .outboxSeams(noDrainer), hooks, unconfirmed);

      assertThat(thrown)
          .isInstanceOf(SandboxLaunchInterruptedException.class);
      assertThat(thrown.getSuppressed())
          .contains(undelivered);
    } finally {
      unconfirmed.set(false);
      assertThat(hooks.runEach())
          .isEmpty();
    }
  }

  private Throwable launchWhoseHandOverFails(Path scratch, Supplier<Process> started, List<String> lines, TestShutdownHooks hooks,
      AtomicBoolean unconfirmed) throws IOException {
    return launchWhoseHandOverFails(scratch, started, lines, TestLaunchServices.stubbed(), hooks, unconfirmed);
  }

  private Throwable launchWhoseHandOverFails(Path scratch, Supplier<Process> started, List<String> lines, MacOsLaunchServices services,
      TestShutdownHooks hooks, AtomicBoolean unconfirmed) throws IOException {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(() -> {
      Thread.currentThread()
          .interrupt();
      return started.get();
    }, timeouts -> port -> List.of(), services
        .registry(hooks.registry())
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, unconfirmed::get)));
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add,
        SeatbeltServiceGrants.DECIDED, host, TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ledger,
            ProxyPortHold::offLoopbackAddresses));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(scratch.toRealPath())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + freePort() + "/"))
        .build();
    Throwable thrown = catchThrowable(() -> launcher.launch(request));
    Thread.interrupted();
    return thrown;
  }

  private Throwable launchWhoseGuardCannotStart(Path scratch, Supplier<Process> started, List<String> lines) throws IOException {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(started, timeouts -> {
      throw new IllegalStateException("the guard cannot ask who listens");
    }, TestLaunchServices.stubbed());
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
