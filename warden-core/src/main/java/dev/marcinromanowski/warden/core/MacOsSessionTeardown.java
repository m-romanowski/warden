package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

final class MacOsSessionTeardown implements MacOsSessionTarget, MacOsShutdownEntry {

  private static final Map<Thread, String> CLOSING = new ConcurrentHashMap<>();
  private static final long NONE = -1;
  private static final String KEEPER_ACT_THREAD = "warden-port-keeper-ended";
  private static final Set<TeardownStep> BEFORE_THE_LEASE = EnumSet.range(TeardownStep.GUARD_CLOSED,
      TeardownStep.RESERVATION_CLOSED);

  private final SessionOutbox outbox;
  private final Consumer<String> events;
  private final SandboxTimeouts timeouts;
  private final Duration reapBound;
  private final UnaryOperator<MacOsPayloadEnd> payloadEnds;
  private final BiFunction<SandboxTimeouts, SessionOutbox, MacOsPortKeeper> portKeepers;
  private final Runnable afterPortKeeperSpawn;
  private final MacOsSessionRegistry registry;
  private final DirectoryAcl directoryAcl;
  private final ProxyReservation reservation;
  private final boolean recovered;
  private final long boundEndNanos;
  private final SignalGate signals = new SignalGate();
  private final Map<Thread, Optional<Throwable>> delivering = new ConcurrentHashMap<>();
  private final Set<TeardownStep> held = EnumSet.noneOf(TeardownStep.class);
  private final Map<SandboxResource, Throwable> unsurfaced = new EnumMap<>(SandboxResource.class);
  private final AtomicBoolean actedOnTheKeeper = new AtomicBoolean();
  private volatile Path directory;
  private volatile MacOsSessionOwner owner;
  private volatile SessionHolds holds = new SessionHolds();
  private volatile Optional<ControlPlaneMarker> marker = Optional.empty();
  private volatile SandboxProxyServer proxy;
  private volatile Path profile;
  private volatile Process process;
  private volatile MacOsPayloadEnd payloadEnd;
  private volatile Optional<SandboxControlPlaneBindGuard> guard = Optional.empty();
  private volatile Optional<SandboxControlPlaneBindGuard> restarted = Optional.empty();
  private volatile MacOsPortKeeperToken endedKeeper;
  private volatile boolean endConfirmed;
  private Supplier<Optional<SandboxControlPlaneBindGuard>> guardStarter = Optional::empty;
  private MacOsPortKeeper keeper;
  private TeardownState state;
  private Thread claimant;

  private MacOsSessionTeardown(SessionOutbox outbox, Consumer<String> events, SandboxTimeouts timeouts, Duration reapBound,
      MacOsLaunchServices services, ProxyReservation reservation, boolean recovered) {
    this.outbox = outbox;
    this.events = events;
    this.timeouts = timeouts;
    this.reapBound = reapBound;
    this.payloadEnds = services.payloadEnds();
    this.portKeepers = services.portKeepers();
    this.afterPortKeeperSpawn = services.afterPortKeeperSpawn();
    this.registry = services.registry();
    this.directoryAcl = services.directoryAcl();
    this.reservation = reservation;
    this.recovered = recovered;
    this.boundEndNanos = System.nanoTime() + reapBound.toNanos();
    this.state = recovered ? TeardownState.CLOSING : TeardownState.LAUNCHING;
    this.claimant = Thread.currentThread();
  }

  static MacOsSessionTeardown launching(SessionOutbox outbox, SandboxTimeouts timeouts, ProxyReservation reservation,
      MacOsLaunchServices services) {
    return new MacOsSessionTeardown(Preconditions.nonNull(outbox, "outbox"), outbox.sink(LineClass.EVENT),
        Preconditions.nonNull(timeouts, "timeouts"), MacOsSessionBounds.of(timeouts)
        .reap(), Preconditions.nonNull(services, "services"), Preconditions.nonNull(reservation, "reservation"), false);
  }

  static MacOsSessionTeardown recovered(MacOsSessionOwner owner, Path directory, SandboxTimeouts timeouts, Duration reapBound,
      MacOsLaunchServices services, Consumer<String> diagnostics) {
    MacOsSessionTeardown teardown = new MacOsSessionTeardown(SessionOutbox.over(diagnostics, timeouts), diagnostics, timeouts,
        Preconditions.nonNull(reapBound, "reapBound"), services, null, true);
    teardown.directory = Preconditions.nonNull(directory, "directory");
    teardown.owner = Preconditions.nonNull(owner, "owner");
    teardown.payloadEnd = services.payloadEnds()
        .apply(new MembershipPayloadEnd(teardown, Optional.empty(), teardown.signals));
    return teardown;
  }

  static void refuseLaunchWhileClosing() {
    String closing = CLOSING.get(Thread.currentThread());
    if (closing != null) {
      throw new IllegalStateException("warden cannot launch while this thread closes session " + closing);
    }
  }

  @Override
  public MacOsSessionOwner owner() {
    return owner;
  }

  @Override
  public SessionHolds holds() {
    return holds;
  }

  @Override
  public Path directory() {
    return directory;
  }

  @Override
  public Optional<ControlPlaneMarker> marker() {
    return marker;
  }

  @Override
  public void portKeeperEnded(MacOsPortKeeperToken ended) {
    endedKeeper = Preconditions.nonNull(ended, "keeper");
    actOnTheEndedKeeper();
  }

  void madeDirectory(Path made) {
    directory = Preconditions.nonNull(made, "directory");
  }

  void owned(MacOsSessionOwner made) {
    owner = Preconditions.nonNull(made, "owner");
  }

  void marked(ControlPlaneMarker made) {
    marker = Optional.of(Preconditions.nonNull(made, "marker"));
  }

  void markTheControlPlane(HoldSocketBinding binding, int port) {
    Path made = Preconditions.nonNull(directory, "directory");
    marked(ControlPlaneMarker.hold(binding, port, held -> ControlPlanePortHolder.named(held, made, directoryAcl, keeper())));
  }

  void adopted(SessionHolds adopted) {
    holds = Preconditions.nonNull(adopted, "holds");
  }

  int heldDescriptors() {
    return holds.descriptors().length + (marker.isPresent() ? 1 : 0);
  }

  MacOsPortKeeperToken spawnThePortKeeper() {
    return keeper()
        .spawn(this);
  }

  void servedBy(SandboxProxyServer started) {
    proxy = Preconditions.nonNull(started, "proxy");
  }

  void profileAt(Path written) {
    profile = Preconditions.nonNull(written, "profile");
  }

  void started(Process started) {
    process = Preconditions.nonNull(started, "process");
    payloadEnd = payloadEnds.apply(new MembershipPayloadEnd(this, Optional.of(started), signals));
    actOnTheEndedKeeper();
  }

  synchronized void handOver() {
    state = TeardownState.OPEN;
    claimant = null;
    notifyAll();
  }

  void guardedBy(Supplier<Optional<SandboxControlPlaneBindGuard>> starter) {
    guardStarter = Preconditions.nonNull(starter, "starter");
    guard = starter.get();
  }

  Optional<SandboxControlPlaneBindGuard> guard() {
    Optional<SandboxControlPlaneBindGuard> pending = restarted;
    return pending.isPresent() ? pending : guard;
  }

  SignalGate signals() {
    return signals;
  }

  Optional<Throwable> rememberedFor(Thread closer) {
    return delivering.get(closer);
  }

  void delivered(Thread closer) {
    delivering.remove(closer);
  }

  void enterTheHostStart() {
    registry.enterTheHostStart(this);
  }

  @Override
  public void closeAtShutdown() {
    if (claim(Thread.currentThread())) {
      runUnderTheClaim(StopMode.FORCED);
    }
  }

  @Override
  public Duration shutdownWait() {
    return timeouts.shutdownWait();
  }

  void close() {
    Thread closer = Thread.currentThread();
    if (!claim(closer)) {
      return;
    }
    Throwable verdict = runUnderTheClaim(StopMode.GRACEFUL);
    delivering.put(closer, Optional.ofNullable(verdict));
    LaunchCleanup.throwIfPresent(verdict);
  }

  void failedLaunch(Throwable launchFailure) {
    Throwable verdict = runUnderTheClaim(StopMode.GRACEFUL);
    if (verdict instanceof SandboxCleanupIncompleteException incomplete) {
      LaunchCleanup.suppressAll(launchFailure, incomplete.getSuppressed());
      return;
    }
    if (verdict != null) {
      LaunchCleanup.suppressOnto(launchFailure, verdict);
    }
  }

  boolean runRecovered() {
    Throwable verdict = runUnderTheClaim(StopMode.FORCED);
    boolean ended = done();
    if (!ended) {
      verdict = LaunchCleanup.carried(verdict, releaseRecoveredLease());
    }
    LaunchCleanup.throwIfPresent(verdict);
    return ended;
  }

  void destroyForcibly() {
    MacOsPayloadEnd end = payloadEnd;
    if (end == null) {
      return;
    }
    EndProof proof = end.forceEnd(System.nanoTime() + reapBound.toNanos());
    if (proof instanceof EndUnconfirmed unconfirmed) {
      throw unconfirmed(unconfirmed);
    }
    endConfirmed = proof instanceof EndConfirmed;
  }

  private void actOnTheEndedKeeper() {
    MacOsPortKeeperToken ended = endedKeeper;
    if (ended == null || payloadEnd == null || endConfirmed || !actedOnTheKeeper.compareAndSet(false, true)) {
      return;
    }
    SandboxThreads.namedDaemonThread(KEEPER_ACT_THREAD, () -> forceTheEndAfter(ended))
        .start();
  }

  private void forceTheEndAfter(MacOsPortKeeperToken ended) {
    String act = "warden forced the end of macOS session " + sessionId() + " because its port keeper pid " + ended.pid()
        + " ended before the end was confirmed: ";
    try {
      destroyForcibly();
    } catch (RuntimeException | Error failed) {
      events.accept(act + failed);
      if (failed instanceof Error error) {
        throw error;
      }
      return;
    }
    events.accept(act + "the end is confirmed");
  }

  private Throwable releaseRecoveredLease() {
    try {
      MacOsSessionOwner.releaseRecovered(new GaveUp(this));
      return null;
    } catch (RuntimeException | Error failed) {
      return failed;
    }
  }

  private synchronized boolean done() {
    return state == TeardownState.DONE;
  }

  private synchronized boolean claim(Thread closer) {
    if (claimant == closer) {
      throw new IllegalStateException("warden cannot close session " + sessionId() + " from inside its own close on "
          + closer.getName());
    }
    boolean interrupted = false;
    while (claimant != null) {
      try {
        wait();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    if (state == TeardownState.DONE) {
      return false;
    }
    state = TeardownState.CLOSING;
    claimant = closer;
    return true;
  }

  private Throwable runUnderTheClaim(StopMode mode) {
    Thread runner = Thread.currentThread();
    CLOSING.put(runner, sessionId());
    Throwable verdict;
    try {
      verdict = run(mode);
    } finally {
      CLOSING.remove(runner);
      synchronized (this) {
        state = held.contains(recovered ? TeardownStep.LEASE_RELEASED : TeardownStep.OUTBOX_TORN_DOWN) ? TeardownState.DONE
            : TeardownState.UNFINISHED;
        claimant = null;
        notifyAll();
      }
      if (done()) {
        registry.leave(this);
      }
    }
    return verdict;
  }

  private Throwable run(StopMode mode) {
    boolean interrupted = Thread.interrupted();
    TeardownRun run = new TeardownRun();
    try {
      step(run, TeardownStep.GUARD_CLOSED, SandboxResource.CONTROL_PLANE, this::closeTheGuard);
      stopThePayload(run, mode);
      step(run, TeardownStep.SERVING_STOPPED, SandboxResource.PROXY, this::stopServing);
      step(run, TeardownStep.PROFILE_ABSENT, SandboxResource.SESSION_FILES, this::removeTheProfiles);
      run.proof = confirmTheEnd(run);
      if (run.proof instanceof EndConfirmed confirmed) {
        endConfirmed = true;
        held.add(TeardownStep.REAP_CONFIRMED);
        afterTheConfirmation(run, confirmed);
      } else if (owner == null) {
        afterNoOwner(run);
      }
      if (run.proof instanceof EndConfirmed || owner == null) {
        step(run, TeardownStep.GUARD_CLOSED_AGAIN, SandboxResource.CONTROL_PLANE, this::closeTheRestartedGuard);
      }
      deleteTheDirectory(run);
      closeTheReservation(run);
      releaseTheLease(run);
      tearDownTheOutbox(run);
    } finally {
      if (interrupted | Thread.interrupted()) {
        Thread.currentThread()
            .interrupt();
      }
    }
    return verdict(run);
  }

  private void stopThePayload(TeardownRun run, StopMode mode) {
    if (held.contains(TeardownStep.PAYLOAD_STOPPED)) {
      return;
    }
    MacOsPayloadEnd end = payloadEnd;
    try {
      if (end != null) {
        end.stop(mode, System.nanoTime() + (mode == StopMode.FORCED ? 0 : timeouts.gracefulShutdown()
            .toNanos()));
      }
      held.add(TeardownStep.PAYLOAD_STOPPED);
    } catch (RuntimeException | Error failed) {
      run.stopFailure = failed;
      restartTheGuard(run);
    }
  }

  private void restartTheGuard(TeardownRun run) {
    Optional<SandboxControlPlaneBindGuard> pending = restarted;
    if (pending.filter(SandboxControlPlaneBindGuard::running)
        .isPresent()) {
      return;
    }
    try {
      restarted = guardStarter.get();
    } catch (RuntimeException | Error failed) {
      run.failed(SandboxResource.CONTROL_PLANE, failed);
      return;
    }
    held.remove(TeardownStep.GUARD_CLOSED_AGAIN);
    pending.ifPresent(stopped -> attempt(run, SandboxResource.CONTROL_PLANE, stopped::close));
  }

  private EndProof confirmTheEnd(TeardownRun run) {
    MacOsPayloadEnd end = payloadEnd;
    if (end == null && owner != null) {
      end = payloadEnds.apply(new MembershipPayloadEnd(this, Optional.empty(), signals));
      payloadEnd = end;
    }
    if (end == null) {
      return null;
    }
    try {
      return end.confirm(System.nanoTime() + reapBound.toNanos());
    } catch (RuntimeException | Error failed) {
      run.failed(SandboxResource.OWNERSHIP, failed);
      return new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, SandboxEndScanOutcome.notRun(), List.of(),
          Optional.of(failed));
    }
  }

  private void afterTheConfirmation(TeardownRun run, EndConfirmed confirmed) {
    if (run.stopFailure != null) {
      held.add(TeardownStep.PAYLOAD_STOPPED);
    }
    step(run, TeardownStep.RETIRED, SandboxResource.OWNERSHIP, () -> MacOsSessionOwner.retire(confirmed));
    releaseThePorts(run, confirmed);
    closeTheCopies(run, confirmed);
    closeTheMarker(run, confirmed);
  }

  private void closeTheMarker(TeardownRun run, EndConfirmed confirmed) {
    if (held.contains(TeardownStep.PORTS_RELEASED)) {
      step(run, TeardownStep.MARKER_CLOSED, SandboxResource.CONTROL_PLANE, () -> ControlPlaneMarker.close(confirmed));
    }
  }

  private void afterNoOwner(TeardownRun run) {
    held.addAll(EnumSet.of(TeardownStep.REAP_CONFIRMED, TeardownStep.RETIRED, TeardownStep.COPIES_CLOSED,
        TeardownStep.PORTS_RELEASED));
    if (marker.isEmpty()) {
      held.add(TeardownStep.MARKER_CLOSED);
    }
    run.portsReleased = new PortsReleased(this);
  }

  private void releaseThePorts(TeardownRun run, EndConfirmed confirmed) {
    if (held.contains(TeardownStep.DIRECTORY_DELETED)) {
      return;
    }
    held.remove(TeardownStep.PORTS_RELEASED);
    step(run, TeardownStep.PORTS_RELEASED, SandboxResource.PORT_HOLDS, () -> {
      List<MacOsPortKeeperToken> left = keeper()
          .release(confirmed);
      if (!left.isEmpty()) {
        throw new IllegalStateException("the macOS port keeper release left " + left.size() + " carriers of session "
            + sessionId() + ": " + left);
      }
      run.portsReleased = new PortsReleased(this);
    });
  }

  private void closeTheCopies(TeardownRun run, EndConfirmed confirmed) {
    if (held.contains(TeardownStep.COPIES_CLOSED)) {
      return;
    }
    boolean holdsClosed = attempt(run, SandboxResource.PORT_HOLDS, () -> SessionHolds.close(confirmed));
    boolean proxyClosed = attempt(run, SandboxResource.PROXY, this::closeTheProxy);
    if (holdsClosed && proxyClosed) {
      held.add(TeardownStep.COPIES_CLOSED);
    }
  }

  private void closeTheProxy() {
    SandboxProxyServer started = proxy;
    if (started != null) {
      started.close();
    }
  }

  private void deleteTheDirectory(TeardownRun run) {
    if (directory == null) {
      held.add(TeardownStep.DIRECTORY_DELETED);
      return;
    }
    PortsReleased released = run.portsReleased;
    if (released != null) {
      step(run, TeardownStep.DIRECTORY_DELETED, SandboxResource.SESSION_FILES, () -> deleteOrDisown(released));
    }
  }

  private void deleteOrDisown(PortsReleased released) {
    if (recovered) {
      SessionSocketDirectory.disown(released);
      return;
    }
    SessionSocketDirectory.delete(released);
  }

  private void closeTheReservation(TeardownRun run) {
    if (held.containsAll(EnumSet.of(TeardownStep.SERVING_STOPPED, TeardownStep.COPIES_CLOSED, TeardownStep.MARKER_CLOSED))) {
      step(run, TeardownStep.RESERVATION_CLOSED, SandboxResource.RESERVATION, this::closeReservation);
    }
  }

  private void closeReservation() {
    if (reservation != null) {
      reservation.close();
    }
  }

  private void releaseTheLease(TeardownRun run) {
    if (!held.containsAll(BEFORE_THE_LEASE)) {
      return;
    }
    step(run, TeardownStep.LEASE_RELEASED, SandboxResource.OWNERSHIP, () -> {
      if (owner != null) {
        MacOsSessionOwner.releaseLease(new AllStepsHeld(this));
      }
    });
    run.leaseReleasedHere = held.contains(TeardownStep.LEASE_RELEASED);
  }

  private void tearDownTheOutbox(TeardownRun run) {
    if (!recovered && run.leaseReleasedHere) {
      step(run, TeardownStep.OUTBOX_TORN_DOWN, SandboxResource.SESSION_FILES, outbox::torndown);
    }
  }

  private void step(TeardownRun run, TeardownStep step, SandboxResource resource, Runnable action) {
    if (!held.contains(step) && attempt(run, resource, action)) {
      held.add(step);
    }
  }

  private static boolean attempt(TeardownRun run, SandboxResource resource, Runnable action) {
    try {
      action.run();
      return true;
    } catch (RuntimeException | Error failed) {
      run.failed(resource, failed);
      return false;
    }
  }

  private void closeTheGuard() {
    guard.ifPresent(SandboxControlPlaneBindGuard::close);
  }

  private void closeTheRestartedGuard() {
    restarted.ifPresent(SandboxControlPlaneBindGuard::close);
  }

  private void stopServing() {
    SandboxProxyServer started = proxy;
    if (started != null) {
      started.stopServing();
    }
  }

  private void removeTheProfiles() {
    LaunchCleanup.runEach(
        () -> {
          if (profile != null) {
            SeatbeltProfileFile.remove(profile);
          }
        },
        () -> {
          if (owner != null) {
            owner.removeProfile();
          }
        });
  }

  private MacOsPortKeeper keeper() {
    if (keeper == null) {
      keeper = portKeepers.apply(recovered ? timeouts.withPortKeeperRelease(withinTheReapBound()) : timeouts, outbox)
          .runningBeforeTheLine(afterPortKeeperSpawn);
    }
    return keeper;
  }

  private Duration withinTheReapBound() {
    long left = boundEndNanos - System.nanoTime();
    long shortest = SandboxTimeouts.MINIMUM_PORT_KEEPER_RELEASE.toNanos();
    return Duration.ofNanos(Math.min(timeouts.portKeeperRelease()
        .toNanos(), Math.max(left, shortest)));
  }

  private Throwable verdict(TeardownRun run) {
    run.failures.forEach((resource, failure) -> unsurfaced.merge(resource, failure, LaunchCleanup::carried));
    Error error = run.firstError();
    if (run.proof instanceof EndUnconfirmed unconfirmed) {
      SandboxEndUnconfirmedException refusal = unconfirmed(unconfirmed);
      run.everyFailure()
          .stream()
          .filter(failure -> failure != error)
          .forEach(failure -> LaunchCleanup.suppressOnto(refusal, failure));
      return error == null ? refusal : LaunchCleanup.carried(error, refusal);
    }
    reportTheStopFailure(run);
    SandboxCleanupIncompleteException incomplete = surfaced(error);
    if (error == null) {
      return incomplete;
    }
    if (incomplete != null) {
      LaunchCleanup.suppressOnto(error, incomplete);
    }
    return error;
  }

  private void reportTheStopFailure(TeardownRun run) {
    if (run.stopFailure != null && !(run.stopFailure instanceof Error)) {
      events.accept("the stop of macOS session " + sessionId() + " failed, and its end was confirmed: " + run.stopFailure);
    }
  }

  private SandboxCleanupIncompleteException surfaced(Error thrown) {
    if (unsurfaced.isEmpty()) {
      return null;
    }
    SandboxCleanupIncompleteException incomplete = new SandboxCleanupIncompleteException(sessionId(), unsurfaced.keySet());
    unsurfaced.values()
        .stream()
        .filter(failure -> failure != thrown)
        .forEach(failure -> LaunchCleanup.suppressOnto(incomplete, failure));
    unsurfaced.clear();
    return incomplete;
  }

  private SandboxEndUnconfirmedException unconfirmed(EndUnconfirmed proof) {
    Process started = process;
    long root = Optional.ofNullable(owner)
        .flatMap(made -> made.metadata()
            .root())
        .map(MacOsSessionRoot::pid)
        .map(Integer::longValue)
        .orElse(NONE);
    SandboxEndUnconfirmedException refusal = new SandboxEndUnconfirmedException(sessionId(), started == null ? NONE
        : started.pid(), root, proof.reason(), proof.scan(), proof.pids());
    proof.cause()
        .ifPresent(refusal::initCause);
    return refusal;
  }

  private String sessionId() {
    Path made = directory;
    return made == null ? "-" : String.valueOf(made.getFileName());
  }

  static final class PortsReleased {

    private final MacOsSessionTarget target;

    private PortsReleased(MacOsSessionTarget target) {
      this.target = Preconditions.nonNull(target, "target");
    }

    MacOsSessionTarget target() {
      return target;
    }
  }

  static final class AllStepsHeld {

    private final MacOsSessionTarget target;

    private AllStepsHeld(MacOsSessionTarget target) {
      this.target = Preconditions.nonNull(target, "target");
    }

    MacOsSessionTarget target() {
      return target;
    }
  }

  static final class GaveUp {

    private final MacOsSessionTarget target;

    private GaveUp(MacOsSessionTarget target) {
      this.target = Preconditions.nonNull(target, "target");
    }

    MacOsSessionTarget target() {
      return target;
    }
  }
}
