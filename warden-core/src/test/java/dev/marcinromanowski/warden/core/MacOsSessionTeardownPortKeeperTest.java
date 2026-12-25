package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntFunction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.MAC)
class MacOsSessionTeardownPortKeeperTest {

  private static final SandboxTimeouts QUICK = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(10));
  private static final long WAIT_SECONDS = 10;
  private static final String ACT_THREAD = "warden-port-keeper-ended";
  private static final int MARKER = 30;
  private static final IntFunction<SandboxEstablishmentException> HELD_BY = port -> new SandboxEstablishmentException("held "
      + port);
  private static final String MARKER_CLOSE = "close 30";
  private static final int RACE_ROUNDS = 1000;
  private static final int STAGGER_STEPS = 100;
  private static final long STAGGER_STEP_NANOS = 200;
  private static final String EXIT_LINE = "macOS port keeper pid 4101 unique ID 94101 ended at monotonic ";

  private final ScriptedPortKeeperKernel kernel = new ScriptedPortKeeperKernel();
  private final List<MacOsPortKeeper> built = new CopyOnWriteArrayList<>();
  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final AtomicInteger forceEnds = new AtomicInteger();
  private final CountDownLatch forced = new CountDownLatch(1);
  private final List<LiveThread> before = WardenThreads.live();
  private final SessionOutbox outbox = TestOutboxes.handedOver(lines::add, QUICK);

  @Test
  void refusedStartWithAnUnreapedIntermediateKeepsTheDirectoryAndListsTheIntermediate() {
    kernel.intermediateExits = false;
    kernel.afterSpawn = scripted -> {
      ScriptedKeeperProcess intermediate = scripted.processes.get(ScriptedPortKeeperKernel.INTERMEDIATE);
      intermediate.survivesKill = true;
      intermediate.arguments = Optional.of(List.of(MacOsPortKeeper.PERL));
    };
    MacOsSessionTeardown teardown = prepared(services());
    Path directory = teardown.directory();

    SandboxEstablishmentException refused = catchThrowableOfType(SandboxEstablishmentException.class,
        teardown::spawnThePortKeeper);
    teardown.failedLaunch(refused);

    assertThat(refused)
        .hasMessageContaining("did not end within");
    assertThat(refused.getSuppressed())
        .anySatisfy(suppressed -> assertThat(suppressed)
            .hasMessageStartingWith("the macOS port keeper release left 1 carriers of session " + directory.getFileName())
            .hasMessageContaining("pid=" + ScriptedPortKeeperKernel.INTERMEDIATE));
    assertThat(directory)
        .isDirectory();
    assertThat(kernel.unreapedChild())
        .isTrue();
    assertThat(built)
        .hasSize(1);

    kernel.processes.get(ScriptedPortKeeperKernel.INTERMEDIATE).survivesKill = false;
    teardown.close();

    assertThat(directory)
        .doesNotExist();
    assertThat(built)
        .hasSize(1);
  }

  @Test
  void armedKeeperThatEndsWhileTheEndIsUnconfirmedForcesTheEndOnceAndReportsTheAct() throws Exception {
    final List<LiveThread> before = WardenThreads.live();
    AtomicBoolean running = new AtomicBoolean(true);
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(end -> counting(TestPayloadEnds.unconfirmedWhile(end, running::get))));
    MacOsPortKeeperToken keeper = teardown.spawnThePortKeeper();
    teardown.started(payload());
    teardown.handOver();

    kernel.opened.getFirst()
        .exit(keeper);

    assertThat(forced.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    running.set(false);
    teardown.close();
    assertThat(forceEnds)
        .hasValue(1);
    assertThat(delivered(teardown))
        .anySatisfy(line -> assertThat(line)
            .startsWith(EXIT_LINE))
        .anySatisfy(line -> assertThat(line)
            .startsWith("warden forced the end of macOS session " + teardown.directory()
                .getFileName() + " because its port keeper pid 4101 ended before the end was confirmed: ")
            .contains("SandboxEndUnconfirmedException"));
    assertThat(WardenThreads.leftSince(before, Duration.ofSeconds(WAIT_SECONDS)))
        .isEmpty();
  }

  @Test
  void watchThatFailsWithaKeeperArmedForcesTheEndOnceAndReportsTheLostWatch() throws Exception {
    AtomicBoolean running = new AtomicBoolean(true);
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(end -> counting(TestPayloadEnds.unconfirmedWhile(end, running::get))));
    teardown.spawnThePortKeeper();
    teardown.started(payload());
    teardown.handOver();

    kernel.opened.getFirst()
        .fail(new IllegalStateException("kevent failed with errno 9"));

    assertThat(forced.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    running.set(false);
    teardown.close();
    assertThat(forceEnds)
        .hasValue(1);
    assertThat(delivered(teardown))
        .anySatisfy(line -> assertThat(line)
            .startsWith("macOS port keeper pid 4101 is no longer watched: ")
            .contains("kevent failed with errno 9"));
  }

  @Test
  void keeperThatEndsBeforeaFailedLaunchsHostStartForcesTheEndOnceTheFailedLaunchRuns() throws Exception {
    AtomicBoolean running = new AtomicBoolean(true);
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(end -> counting(TestPayloadEnds.unconfirmedWhile(end, running::get))));
    MacOsPortKeeperToken keeper = teardown.spawnThePortKeeper();
    ScriptedPortKeeperEvents events = kernel.opened.getFirst();
    events.exit(keeper);
    assertThat(events.closed.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    IllegalStateException launchFailure = new IllegalStateException("the host start failed");

    teardown.failedLaunch(launchFailure);

    assertThat(forced.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    running.set(false);
    teardown.close();
    assertThat(forceEnds)
        .hasValue(1);
  }

  @Test
  void keeperThatEndsBetweenTheConfirmAndItsRecordSignalsNoMemberAndReportsaConfirmedEnd() throws Exception {
    StubProcess member = new StubProcess();
    AtomicInteger forcedAtTheConfirm = new AtomicInteger(-1);
    AtomicReference<MacOsSessionTeardown> made = new AtomicReference<>();
    MacOsPortKeeperToken lost = new MacOsPortKeeperToken(ScriptedPortKeeperKernel.KEEPER, ScriptedPortKeeperKernel.UID, 94_101, 1,
        1, ScriptedPortKeeperKernel.KEEPER);
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(end -> exitingAfterTheConfirm(counting(end), () -> {
          forcedAtTheConfirm.set(member.forced);
          made.get()
              .portKeeperEnded(lost);
          joinTheActThreads();
        })));
    made.set(teardown);
    teardown.started(new MacOsSessionProcess(member, _ -> true));
    teardown.handOver();

    teardown.close();

    assertThat(forceEnds)
        .hasValue(1);
    assertThat(member.forced)
        .isEqualTo(forcedAtTheConfirm.get());
    assertThat(delivered(teardown))
        .singleElement()
        .asString()
        .endsWith("ended before the end was confirmed: the end is confirmed");
  }

  @Test
  void keeperThatEndsAfteraConfirmedCloseWhoseReleaseFailedForcesNothingAndReportsOnlyItsExit() throws Exception {
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(this::counting));
    final MacOsPortKeeperToken keeper = teardown.spawnThePortKeeper();
    final ScriptedPortKeeperEvents events = kernel.opened.getFirst();
    teardown.started(payload());
    teardown.handOver();
    kernel.own.readRefusal = 1;

    Throwable first = catchThrowable(teardown::close);
    events.exit(keeper);

    assertThat(first)
        .isInstanceOf(SandboxCleanupIncompleteException.class)
        .hasMessageContaining(SandboxResource.PORT_HOLDS.name());
    assertThat(events.closed.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    kernel.own.readRefusal = 0;
    teardown.close();
    assertThat(forceEnds)
        .hasValue(0);
    assertThat(delivered(teardown))
        .singleElement()
        .asString()
        .startsWith(EXIT_LINE);
  }

  @Test
  void keeperExitRacingThePayloadStartForcesTheEndExactlyOnce() throws Exception {
    MacOsPortKeeperToken lost = new MacOsPortKeeperToken(ScriptedPortKeeperKernel.KEEPER, ScriptedPortKeeperKernel.UID, 94_101, 1,
        1, ScriptedPortKeeperKernel.KEEPER);
    List<Integer> acts = new ArrayList<>();
    for (int round = 0; round < RACE_ROUNDS; round++) {
      forceEnds.set(0);
      MacOsSessionTeardown teardown = TestSessions.prepared(services()
          .payloadEnds(this::counting), TestReservations.unbudgeted(), TestOutboxes.handedOver(NoOp::ignore, QUICK), QUICK);
      AtomicInteger arrived = new AtomicInteger();
      Process payload = payload();
      long stagger = STAGGER_STEP_NANOS * (round % STAGGER_STEPS);
      Thread ending = new Thread(() -> {
        arriveTogether(arrived);
        long until = System.nanoTime() + stagger;
        while (System.nanoTime() - until < 0) {
          Thread.onSpinWait();
        }
        teardown.portKeeperEnded(lost);
      });
      Thread starting = new Thread(() -> {
        arriveTogether(arrived);
        teardown.started(payload);
      });
      ending.start();
      starting.start();
      ending.join();
      starting.join();
      joinTheActThreads();
      acts.add(forceEnds.get());
      teardown.handOver();
      teardown.close();
    }

    assertThat(acts)
        .containsOnly(1);
  }

  @Test
  void keeperThatEndsBeforeThePayloadStartsForcesTheEndOnceThePayloadStarts() throws Exception {
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(this::counting));
    MacOsPortKeeperToken keeper = teardown.spawnThePortKeeper();
    ScriptedPortKeeperEvents events = kernel.opened.getFirst();

    events.exit(keeper);
    assertThat(events.closed.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    assertThat(forceEnds)
        .hasValue(0);
    teardown.started(payload());
    teardown.handOver();

    assertThat(forced.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    teardown.close();
    assertThat(forceEnds)
        .hasValue(1);
    assertThat(delivered(teardown))
        .anySatisfy(line -> assertThat(line)
            .startsWith("warden forced the end of macOS session " + teardown.directory()
                .getFileName() + " because its port keeper pid 4101 ended before the end was confirmed: the end is confirmed"));
  }

  @Test
  void keeperThatEndsAfterTheConfirmedEndForcesNothingAndReportsOnlyItsExit() throws Exception {
    MacOsSessionTeardown teardown = prepared(services()
        .payloadEnds(this::counting));
    final MacOsPortKeeperToken keeper = teardown.spawnThePortKeeper();
    final ScriptedPortKeeperEvents events = kernel.opened.getFirst();
    teardown.started(payload());
    teardown.handOver();
    teardown.destroyForcibly();

    events.exit(keeper);

    assertThat(events.closed.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    joinTheActThreads();
    teardown.close();
    assertThat(forceEnds)
        .hasValue(1);
    assertThat(delivered(teardown))
        .singleElement()
        .asString()
        .startsWith(EXIT_LINE);
  }

  @Test
  void latchStaysShutWhileTheReleaseLeftaCarrierSoTheReservationStaysOpen() {
    ProxyBudgetLedger ledger = ledger();
    MacOsSessionTeardown teardown = prepared(services(), reserved(ledger));
    teardown.handOver();
    final Path directory = teardown.directory();
    ScriptedKeeperProcess survivor = kernel.carrier(4500, nonceOf(teardown));
    survivor.survivesKill = true;

    Throwable first = catchThrowable(teardown::close);

    assertThat(first)
        .isInstanceOf(SandboxCleanupIncompleteException.class)
        .hasMessageContaining(SandboxResource.PORT_HOLDS.name());
    assertThat(ledger.reservedDescriptors())
        .isPositive();
    assertThat(directory)
        .isDirectory();

    survivor.survivesKill = false;
    teardown.close();

    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(directory)
        .doesNotExist();
  }

  @Test
  void markerStaysHeldWhileTheReleaseLeftaCarrierAndClosesInTheRunWhoseRescanFindsNone() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER);
    MacOsSessionTeardown teardown = prepared(services(), TestReservations.unbudgeted());
    teardown.marked(ControlPlaneMarker.hold(binding, ScriptedPortKeeperKernel.CONTROL_PLANE, HELD_BY));
    teardown.handOver();
    ScriptedKeeperProcess survivor = kernel.carrier(4500, nonceOf(teardown));
    survivor.survivesKill = true;

    catchThrowable(teardown::close);

    assertThat(binding.calls())
        .doesNotContain(MARKER_CLOSE);

    survivor.survivesKill = false;
    teardown.close();

    assertThat(binding.calls())
        .containsOnlyOnce(MARKER_CLOSE);
  }

  @Test
  void markerClosedIsHeldOnlyOnceTheMarkersCloseReturns() {
    ProxyBudgetLedger ledger = ledger();
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER)
        .closingWith(MARKER, -5);
    MacOsSessionTeardown teardown = prepared(services(), reserved(ledger));
    teardown.marked(ControlPlaneMarker.hold(binding, ScriptedPortKeeperKernel.CONTROL_PLANE, HELD_BY));
    teardown.handOver();

    Throwable first = catchThrowable(teardown::close);

    assertThat(first)
        .isInstanceOf(SandboxCleanupIncompleteException.class)
        .hasMessageContaining(SandboxResource.CONTROL_PLANE.name());
    assertThat(binding.calls())
        .containsOnlyOnce(MARKER_CLOSE);
    assertThat(ledger.reservedDescriptors())
        .isPositive();

    teardown.close();

    assertThat(binding.calls())
        .containsOnlyOnce(MARKER_CLOSE);
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  void descriptorsTheReservationIsTruedUpForAreEveryAdoptedHoldAndTheMarker() {
    MacOsSessionTeardown teardown = prepared(services());
    teardown.handOver();
    int holds = teardown.heldDescriptors();

    teardown.marked(ControlPlaneMarker.hold(RecordingHoldSocketBinding.opening(MARKER), ScriptedPortKeeperKernel.CONTROL_PLANE,
        HELD_BY));

    assertThat(holds)
        .isEqualTo(ScriptedPortKeeperKernel.PASSED.length);
    assertThat(teardown.heldDescriptors())
        .isEqualTo(ScriptedPortKeeperKernel.PASSED.length + 1);
    teardown.close();
  }

  private MacOsLaunchServices services() {
    return TestLaunchServices.stubbed()
        .portKeepers((timeouts, outbox) -> {
          MacOsPortKeeper made = new MacOsPortKeeper(kernel, new PortKeeperWatch(kernel), timeouts, outbox);
          built.add(made);
          return made;
        });
  }

  private MacOsSessionTeardown prepared(MacOsLaunchServices services) {
    return prepared(services, TestReservations.unbudgeted());
  }

  private MacOsSessionTeardown prepared(MacOsLaunchServices services, ProxyReservation reservation) {
    MacOsSessionTeardown teardown = TestSessions.prepared(services, reservation, outbox, QUICK);
    teardown.adopted(TestSessionTarget.passing(teardown.owner(), RecordingHoldSocketBinding.asSet(),
        ScriptedPortKeeperKernel.PASSED)
        .holds());
    return teardown;
  }

  private static ProxyBudgetLedger ledger() {
    return new ProxyBudgetLedger(() -> new HostCeilings(Long.MAX_VALUE, OptionalLong.empty()));
  }

  private static ProxyReservation reserved(ProxyBudgetLedger ledger) {
    return ledger.reserve(1, 1, ProxyFixedShare.MAC_OS, 0);
  }

  private static String nonceOf(MacOsSessionTeardown teardown) {
    return teardown.owner()
        .metadata()
        .nonce()
        .orElseThrow();
  }

  private static Process payload() {
    return new MacOsSessionProcess(new StubProcess(), _ -> true);
  }

  private MacOsPayloadEnd counting(MacOsPayloadEnd delegate) {
    return new MacOsPayloadEnd() {
      @Override
      public void stop(StopMode mode, long deadlineNanos) {
        delegate.stop(mode, deadlineNanos);
      }

      @Override
      public EndProof forceEnd(long deadlineNanos) {
        try {
          return delegate.forceEnd(deadlineNanos);
        } finally {
          forceEnds.incrementAndGet();
          forced.countDown();
        }
      }

      @Override
      public EndProof confirm(long deadlineNanos) {
        return delegate.confirm(deadlineNanos);
      }

      @Override
      public boolean ended() {
        return delegate.ended();
      }
    };
  }

  private static void arriveTogether(AtomicInteger arrived) {
    arrived.incrementAndGet();
    while (arrived.get() < 2) {
      Thread.onSpinWait();
    }
  }

  private static MacOsPayloadEnd exitingAfterTheConfirm(MacOsPayloadEnd delegate, InterruptibleAction afterTheConfirm) {
    return new MacOsPayloadEnd() {
      @Override
      public void stop(StopMode mode, long deadlineNanos) {
        delegate.stop(mode, deadlineNanos);
      }

      @Override
      public EndProof forceEnd(long deadlineNanos) {
        return delegate.forceEnd(deadlineNanos);
      }

      @Override
      public EndProof confirm(long deadlineNanos) {
        EndProof proof = delegate.confirm(deadlineNanos);
        if (proof instanceof EndConfirmed) {
          try {
            afterTheConfirm.run();
          } catch (InterruptedException interrupted) {
            Thread.currentThread()
                .interrupt();
          }
        }
        return proof;
      }

      @Override
      public boolean ended() {
        return delegate.ended();
      }
    };
  }

  private static void joinTheActThreads() throws InterruptedException {
    for (Thread thread : Thread.getAllStackTraces()
        .keySet()) {
      if (thread.getName()
          .equals(ACT_THREAD)) {
        thread.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS));
      }
    }
  }

  private List<String> delivered(MacOsSessionTeardown teardown) throws InterruptedException {
    assertThat(teardown.directory())
        .doesNotExist();
    assertThat(WardenThreads.endedSince(before, OutboxSeams.DELIVERY_THREAD, Duration.ofSeconds(WAIT_SECONDS)))
        .isTrue();
    return lines;
  }
}
