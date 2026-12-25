package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsSessionTeardownTest {

  private static final SandboxTimeouts QUICK = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(10));

  private final ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final List<SandboxProxyServer> proxies = new CopyOnWriteArrayList<>();

  @TempDir
  private Path scratch;

  @AfterEach
  void closeTheProxies() {
    proxies.forEach(SandboxProxyServer::close);
  }

  @Test
  void servingStopFailureDeletesTheDirectoryKeepsTheReservationAndTheOutboxAndaLaterCloseReleasesThem() throws InterruptedException {
    AtomicBoolean failing = new AtomicBoolean(true);
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new ForcedStubProcess(Optional.empty(), true), stopping(failing),
        lines::add);

    Throwable first = catchThrowable(session.process()::close);

    assertThat(first)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.PROXY));
    assertThat(session.directory())
        .doesNotExist();
    assertThat(ledger.reservedDescriptors())
        .isPositive();
    assertThat(session.outbox()
        .awaitDrained(Duration.ofMillis(300)))
        .isFalse();

    failing.set(false);
    session.process()
        .close();

    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(session.outbox()
        .awaitDrained(Duration.ofSeconds(10)))
        .isTrue();
  }

  @Test
  void unconfirmedEndKeepsEveryResourceAndaCloseAfterTheEndReleasesThem() throws IOException {
    AtomicBoolean running = new AtomicBoolean(true);
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, running::get)), new ForcedStubProcess(Optional.empty(), true),
        new Server(), lines::add);

    Throwable first = catchThrowable(session.process()::close);

    assertThat(first)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(session.directory())
        .isDirectory();
    assertThat(TestLeases.answer(session.directory()))
        .isEqualTo("BUSY");
    assertThat(ledger.reservedDescriptors())
        .isPositive();

    running.set(false);
    session.process()
        .close();

    assertThat(session.directory())
        .doesNotExist();
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  void laterCloseAsksForTheEndAgainAndThrowsAgainUntilTheMembersHaveEnded() {
    AtomicBoolean running = new AtomicBoolean(true);
    AtomicInteger asked = new AtomicInteger();
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, () -> {
          asked.incrementAndGet();
          return running.get();
        })), new ForcedStubProcess(Optional.empty(), true), new Server(), lines::add);

    Throwable first = catchThrowable(session.process()::close);
    int askedByTheFirst = asked.get();
    Throwable second = catchThrowable(session.process()::close);
    final int askedByBoth = asked.get();
    running.set(false);
    Throwable third = catchThrowable(session.process()::close);

    assertThat(List.of(first, second))
        .allSatisfy(thrown -> assertThat(thrown)
            .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
                .isEqualTo(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED)));
    assertThat(askedByBoth)
        .isGreaterThan(askedByTheFirst);
    assertThat(third)
        .isNull();
  }

  @Test
  void closeWhoseEarlierRunWasUnconfirmedWithaFailureReturnsOnceEveryStepHolds() {
    AtomicBoolean running = new AtomicBoolean(true);
    AtomicBoolean failing = new AtomicBoolean(true);
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, running::get)), new ForcedStubProcess(Optional.empty(), true),
        stopping(failing), lines::add);

    Throwable first = catchThrowable(session.process()::close);
    running.set(false);
    failing.set(false);
    Throwable second = catchThrowable(session.process()::close);

    assertThat(first)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(first.getSuppressed())
        .extracting(Throwable::getMessage)
        .contains("Failed to stop sandbox proxy server");
    assertThat(second)
        .isNull();
    assertThat(session.directory())
        .doesNotExist();
  }

  @Test
  void shutdownCloseThatFailsaStepLeavesTheFailureForTheConsumersClose() {
    AtomicBoolean failing = new AtomicBoolean(true);
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new ForcedStubProcess(Optional.empty(), true),
        stopping(failing), lines::add);

    session.teardown()
        .closeAtShutdown();
    failing.set(false);
    Throwable consumers = catchThrowable(session.process()::close);

    assertThat(consumers)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.PROXY));
    assertThat(session.directory())
        .doesNotExist();
  }

  @Test
  void recoveredRunOfaLaunchedSessionIsRefusedAndKeepsItsLease() {
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new ForcedStubProcess(Optional.empty(), true), new Server(),
        lines::add);

    Throwable refused = catchThrowable(session.teardown()::runRecovered);
    String lease = TestLeases.answer(session.directory());
    session.process()
        .close();

    assertThat(refused)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("recovered");
    assertThat(lease)
        .isEqualTo("BUSY");
    assertThat(session.directory())
        .doesNotExist();
  }

  @Test
  void destroyForciblyOfanEndItCannotConfirmThrowsTheUnconfirmedEnd() {
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, () -> true)), new ForcedStubProcess(Optional.empty(), true),
        new Server(), lines::add);

    assertThatThrownBy(session.process()::destroyForcibly)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
  }

  @Test
  void gracefulCloseKillsTheSessionGroupOfaPayloadThatOutlivesTheTerm() {
    List<String> signals = new CopyOnWriteArrayList<>();
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new MacOsSessionProcess(payload,
        signal -> signals.add(signal)), new Server(), lines::add);

    session.process()
        .close();

    assertThat(signals)
        .contains("-KILL");
  }

  @Test
  void destroyForciblyKillsTheSessionGroupAndaLaterCloseFinishes() {
    List<String> signals = new CopyOnWriteArrayList<>();
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new MacOsSessionProcess(new StubProcess(),
        signal -> signals.add(signal)), new Server(), lines::add);

    session.process()
        .destroyForcibly();

    assertThat(signals)
        .contains("-KILL");
    session.process()
        .close();
    assertThat(session.directory())
        .doesNotExist();
  }

  @Test
  void closeFromInsideItsOwnStopIsRefusedAndTheOuterCloseFinishes() throws InterruptedException {
    AtomicReference<MacOsSessionTeardown> handle = new AtomicReference<>();
    final List<LiveThread> before = WardenThreads.live();
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> new StoppingWith(end, () -> handle.get()
            .close())), new ForcedStubProcess(Optional.empty(), true), new Server(), lines::add);
    handle.set(session.teardown());
    RecordFlockProbe lease = null;
    try {
      lease = RecordFlockProbe.on(session.directory());
      final String duringTheSession = lease.ownerLock();

      session.process()
          .close();

      assertThat(lines)
          .filteredOn(line -> line.startsWith("the stop of macOS session"))
          .singleElement()
          .asString()
          .contains("from inside its own close");
      assertThat(session.directory())
          .doesNotExist();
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
    }
  }

  @Test
  void launchFromaThreadThatClosesaSessionIsRefused() {
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(NoOp::ignore,
        new StubSeatbeltLaunchHost(() -> new ForcedStubProcess(Optional.empty(), true)));
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> new StoppingWith(end, () -> launcher.launch(SandboxLaunchRequest.command("/usr/bin/true")
            .sandboxRoot(scratch)
            .logFile(scratch.resolve("launch.log")
                .toFile())
            .build()))), new ForcedStubProcess(Optional.empty(), true), new Server(), lines::add);

    session.process()
        .close();

    assertThat(lines)
        .filteredOn(line -> line.startsWith("the stop of macOS session"))
        .singleElement()
        .asString()
        .contains("warden cannot launch while this thread closes session " + session.directory()
            .getFileName());
  }

  @Test
  void errorOfaStepIsThrownFirstWithTheIncompleteCloseSuppressed() {
    StubError failure = new StubError();
    AtomicBoolean thrownOnce = new AtomicBoolean();
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new ForcedStubProcess(Optional.empty(), true), new Server() {
      @Override
      protected void doStop() throws Exception {
        super.doStop();
        if (thrownOnce.compareAndSet(false, true)) {
          throw failure;
        }
      }
    }, lines::add);

    Throwable thrown = catchThrowable(session.process()::close);

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOf(SandboxCleanupIncompleteException.class);
  }

  @Test
  void closeFromTheDeliveryOfItsOwnLinesRepeatsItsVerdict() {
    AtomicReference<OsSandboxedProcess> handle = new AtomicReference<>();
    AtomicReference<Throwable> repeated = new AtomicReference<>();
    AtomicBoolean failing = new AtomicBoolean(true);
    TeardownTestSession session = session(TestLaunchServices.stubbed()
        .payloadEnds(end -> new StoppingWith(end, () -> {
          throw new IllegalStateException("stop refused");
        })), new ForcedStubProcess(Optional.empty(), true), stopping(failing), line -> {
          if (line.startsWith("the stop of macOS session")) {
            repeated.set(catchThrowable(handle.get()::close));
          }
        });
    handle.set(session.process());

    Throwable thrown = catchThrowable(session.process()::close);

    failing.set(false);

    assertThat(thrown)
        .isInstanceOf(SandboxCleanupIncompleteException.class);
    assertThat(repeated.get())
        .isSameAs(thrown);
  }

  @Test
  void closeOnAnInterruptedThreadFinishesAndKeepsTheInterrupt() {
    TeardownTestSession session = session(TestLaunchServices.stubbed(), new ForcedStubProcess(Optional.empty(), true), new Server(),
        lines::add);
    Thread.currentThread()
        .interrupt();
    boolean kept;
    try {
      session.process()
          .close();
    } finally {
      kept = Thread.interrupted();
    }

    assertThat(kept)
        .isTrue();
    assertThat(session.directory())
        .doesNotExist();
  }

  @Test
  void recoveredSessionWhoseEndItCannotConfirmGivesUpKeepingTheRecordAndTheDirectoryAndFreesTheLease() throws IOException {
    Path directory = TestSessionRoots.newSession(scratch, new StubDirectoryAcl())
        .path();
    TestSessions.abandoned(directory, QUICK, Optional.empty(), true);
    MacOsSessionOwner owner = TestOwners.recover(directory, new StubDirectoryAcl(), StubMacOsLaunchAccess::new,
        Duration.ofSeconds(1), NoOp::ignore)
        .orElseThrow();
    MacOsSessionTeardown recovered = MacOsSessionTeardown.recovered(owner, directory, QUICK, QUICK.gracefulShutdown(),
        TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, () -> true)), lines::add);

    assertThatThrownBy(recovered::runRecovered)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(directory.resolve(MacOsSessionMetadata.FILE_NAME))
        .exists();
    assertThat(TestLeases.answer(directory))
        .isEqualTo("ACQUIRED");
  }

  @Test
  void recoveredForceEndMakesTheKernelCallsOfaRecoveredRunAndNoMore() throws IOException {
    StubMacOsProcessAccess forced = new StubMacOsProcessAccess();
    StubMacOsProcessAccess run = new StubMacOsProcessAccess();

    MacOsSessionTeardown forcing = recoveredOver(forced);
    MacOsSessionTeardown running = recoveredOver(run);
    forcing.destroyForcibly();
    running.runRecovered();

    assertThat(kernelCalls(forced))
        .isEqualTo(kernelCalls(run))
        .isNotEqualTo(kernelCalls(new StubMacOsProcessAccess()));
  }

  @Test
  void leaseReleaseRefusesaNullProof() {
    assertThatThrownBy(() -> MacOsSessionOwner.releaseLease(null))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void recoveredLeaseReleaseRefusesaNullProof() {
    assertThatThrownBy(() -> MacOsSessionOwner.releaseRecovered(null))
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void forcedDestroyBeforeThePayloadStartedForcesTheEndThroughTheSessionsMembers() {
    AtomicInteger proofs = new AtomicInteger();
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, () -> proofs.incrementAndGet() < 0));
    ProxyReservation reservation = ledger.reserve(1, 1, ProxyFixedShare.MAC_OS, 0);
    MacOsSessionTeardown teardown = TestSessions.prepared(services, reservation, SessionOutbox.handedOver(lines::add, QUICK), QUICK);

    teardown.destroyForcibly();
    final int afterTheDestroy = proofs.get();
    teardown.failedLaunch(new IllegalStateException("the host start failed"));

    assertThat(afterTheDestroy)
        .isEqualTo(1);
  }

  @Test
  void directoryDeleteRefusesaNullProof() {
    assertThatThrownBy(() -> SessionSocketDirectory.delete(null))
        .isInstanceOf(NullPointerException.class);
  }

  private TeardownTestSession session(MacOsLaunchServices services, Process payload, Server server, Consumer<String> diagnostics) {
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "teardown", NoOp::ignore, new SandboxSocketAddressResolver(), server);
    proxies.add(proxy);
    ProxyReservation reservation = ledger.reserve(1, 1, ProxyFixedShare.MAC_OS, 0);
    SessionOutbox outbox = SessionOutbox.handedOver(diagnostics, QUICK);
    MacOsSessionTeardown teardown = TestSessions.prepared(services, reservation, outbox, QUICK);
    Path directory = teardown.directory();
    OsSandboxedProcess process = TestSessions.openPrepared(teardown, payload, proxy, null, Optional.empty(), outbox, QUICK,
        TestHostTools.netstatQueries(QUICK));
    return new TeardownTestSession(process, teardown, directory, outbox);
  }

  private MacOsSessionTeardown recoveredOver(StubMacOsProcessAccess kernel) throws IOException {
    Path directory = TestSessionRoots.newSession(scratch, new StubDirectoryAcl())
        .path();
    TestSessions.abandoned(directory, QUICK, Optional.empty(), true);
    MacOsSessionOwner owner = TestOwners.recover(directory, new StubDirectoryAcl(), () -> kernel, Duration.ofSeconds(1),
            NoOp::ignore)
        .orElseThrow();
    return MacOsSessionTeardown.recovered(owner, directory, QUICK, QUICK.gracefulShutdown(), TestLaunchServices.stubbed(),
        lines::add);
  }

  private static List<Integer> kernelCalls(StubMacOsProcessAccess kernel) {
    return List.of(kernel.listings, kernel.sandboxQueries, kernel.signatureQueries, kernel.signals.size());
  }

  private static Server stopping(AtomicBoolean failing) {
    return new Server() {
      @Override
      protected void doStop() throws Exception {
        super.doStop();
        if (failing.get()) {
          throw new IllegalStateException("the server did not stop cleanly");
        }
      }
    };
  }
}
