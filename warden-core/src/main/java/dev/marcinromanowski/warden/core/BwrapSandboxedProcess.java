package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalControl;
import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

final class BwrapSandboxedProcess implements SandboxedProcess {

  private static final long END_POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(1);
  private static final Duration UNBOUNDED = UnboundedWait.FROM;

  private final Process process;
  private final BackendExit exit;
  private final SessionEnd end;
  private final Optional<ManagedEmbeddedTerminal> terminal;
  private final SandboxProxyServer proxy;
  private final Optional<ControlPlaneRelay> controlPlaneRelay;
  private final BwrapSession session;
  private final Optional<URI> resolvedControlPlaneUri;
  private final ProcessView processView;
  private final ProxyReservation reservation;
  private final GracefulRequestThread gracefulRequest;
  private final AtomicReference<BeyondTheInit> termRound = new AtomicReference<>();
  private final AtomicBoolean roundErrorTaken = new AtomicBoolean();
  private final AtomicBoolean roundExceptionsReported = new AtomicBoolean();
  private final Object scanLock = new Object();
  private SandboxEndScanOutcome scanOutcome = SandboxEndScanOutcome.notRun();
  private boolean scanAfterConfirm;
  private boolean carriersLeft;
  private final Object stopping = new Object();
  private final SignalGate signals = new SignalGate();
  private final ReleaseOnce release = new ReleaseOnce();
  private final Set<Thread> closing = ConcurrentHashMap.newKeySet();
  private final Map<Thread, Optional<Throwable>> delivering = new ConcurrentHashMap<>();
  private final Map<SandboxResource, Throwable> unsurfaced = new EnumMap<>(SandboxResource.class);
  private boolean released;
  private boolean proxyFailing;
  private final BeyondTheInit round;
  private final Runnable forcedKill;

  BwrapSandboxedProcess(
      OuterProcess outer,
      SessionEnd end,
      ReservedProxy proxy,
      Optional<ControlPlaneRelay> controlPlaneRelay,
      BwrapSession session,
      Optional<URI> resolvedControlPlaneUri,
      OuterWatch watch
  ) {
    this.reservation = proxy.reservation();
    this.process = outer.process();
    this.exit = outer.exit();
    this.end = end;
    this.terminal = watch.terminal();
    this.proxy = proxy.server();
    this.controlPlaneRelay = controlPlaneRelay;
    this.session = session;
    this.resolvedControlPlaneUri = resolvedControlPlaneUri;
    this.processView = watch.view();
    this.gracefulRequest = new GracefulRequestThread("warden-destroy-" + process.pid());
    this.round = new BeyondTheInit(exit, new CopyOnWriteArrayList<>(), watch.view()::isNamespaceInit, watch.view(), System::nanoTime,
        signals);
    this.forcedKill = LaunchCleanup.eachOf(
        this::shutTheGate,
        this::killTheInitThroughItsPidfd,
        () -> exit.signal(BackendSignal.KILL),
        this::stopTheRequestAndClaimTheRound,
        this::throwTheRoundsErrorOnce
    );
  }

  @Override
  public boolean isAlive() {
    return process.isAlive() || !end.initGone();
  }

  @Override
  public long pid() {
    return process.pid();
  }

  @Override
  public Optional<Integer> exitCode() {
    if (isAlive()) {
      return Optional.empty();
    }
    try {
      return Optional.of(process.exitValue());
    } catch (IllegalThreadStateException _) {
      return Optional.empty();
    }
  }

  @Override
  public void destroy() {
    gracefulRequest.askUnlessAsking(listsAgain -> {
      if (termRound.compareAndSet(null, round)) {
        ProcessTree.askThroughNamespaceInit(round, graceful(), listsAgain);
      }
    });
  }

  @Override
  public void destroyForcibly() {
    forcedKill.run();
  }

  private void shutTheGate() {
    signals.killing();
    processView.gateShut();
  }

  private void killTheInitThroughItsPidfd() {
    KillAnswer answer = end.killInit();
    if (answer.failed()) {
      throw new IllegalStateException("the kill of the sandbox's pid-namespace init " + end.initPid() + " through its pidfd "
          + answer.described());
    }
  }

  @Override
  public boolean waitFor(Duration timeout) {
    boolean bounded = timeout.compareTo(UNBOUNDED) < 0;
    long deadline = bounded ? System.nanoTime() + timeout.toNanos() : 0;
    try {
      if (!bounded) {
        process.waitFor();
      } else if (!process.waitFor(timeout.toNanos(), TimeUnit.NANOSECONDS)) {
        return false;
      }
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
    while (!end.initGone()) {
      if (Thread.currentThread()
          .isInterrupted() || bounded && System.nanoTime() - deadline >= 0) {
        return false;
      }
      LockSupport.parkNanos(END_POLL_NANOS);
    }
    return true;
  }

  @Override
  public Optional<URI> controlPlaneUri() {
    return resolvedControlPlaneUri;
  }

  @Override
  public Optional<EmbeddedTerminalControl> embeddedTerminalControl() {
    return terminal.map(control -> control);
  }

  @Override
  public void close() {
    Thread closer = Thread.currentThread();
    if (closing.contains(closer)) {
      throw new IllegalStateException("warden cannot close sandboxed process pid=" + process.pid() + " from inside its own"
          + " close on " + closer.getName());
    }
    Optional<Throwable> remembered = delivering.get(closer);
    if (remembered != null) {
      remembered.ifPresent(LaunchCleanup::throwIfPresent);
      return;
    }
    CloseDiagnostics diagnostics = session.diagnostics();
    diagnostics.enter();
    Throwable own;
    closing.add(closer);
    try {
      own = verdict(diagnostics);
    } catch (RuntimeException | Error unexpected) {
      own = unexpected;
    } finally {
      closing.remove(closer);
    }
    List<CollectedFailure> collected;
    delivering.put(closer, Optional.ofNullable(own));
    try {
      collected = diagnostics.leaveAndDeliver();
    } finally {
      delivering.remove(closer);
    }
    throwAfterTheDelivery(own, collected, diagnostics);
  }

  private Throwable verdict(CloseDiagnostics diagnostics) {
    Throwable stopFailure = null;
    try {
      stopTheRound(diagnostics);
    } catch (RuntimeException | Error failure) {
      stopFailure = failure;
    }
    BeyondTheInit claimed = termRound.get();
    Throwable roundFailure = claimed == null ? null : claimed.failure();
    KillAnswer kill = end.killInit();
    boolean confirmedBefore = end.awaitEnd(exit);
    Throwable stopped = stopFailure;
    return release.runInTurn(() -> verdictInTurn(diagnostics, stopped, roundFailure, kill, confirmedBefore));
  }

  private Throwable verdictInTurn(CloseDiagnostics diagnostics, Throwable stopFailure, Throwable roundFailure, KillAnswer kill,
      boolean confirmedBefore) {
    boolean[] scannedAfterTheConfirmation = {false};
    List<TaggedStep> steps = stepsOfThisTurn(confirmedBefore, scannedAfterTheConfirmation);
    Map<SandboxResource, Throwable> failures = LaunchCleanup.runEachTagged(steps);
    boolean proxyRan = steps.stream()
        .anyMatch(step -> step.resource() == SandboxResource.PROXY);
    if (proxyRan) {
      proxyFailing = failures.containsKey(SandboxResource.PROXY);
    }
    if (proxyRan && !proxyFailing) {
      unsurfaced.remove(SandboxResource.PROXY);
    }
    failures.forEach((resource, failure) -> unsurfaced.merge(resource, failure, LaunchCleanup::carried));
    Throwable[] releaseFailures = failures.values()
        .toArray(Throwable[]::new);
    boolean confirmed = end.initGone() && exit.ended();
    if (confirmed) {
      scanAgainAfterTheConfirmation(scannedAfterTheConfirmation[0], diagnostics);
    }
    SandboxEndUnconfirmedException unconfirmed = unconfirmed(confirmed);
    Error error = firstError(roundFailure, stopFailure, firstError(releaseFailures));
    if (unconfirmed != null) {
      Throwable[] carried = new Throwable[releaseFailures.length + 2];
      carried[0] = roundFailure;
      carried[1] = stopFailure;
      System.arraycopy(releaseFailures, 0, carried, 2, releaseFailures.length);
      return carrying(unconfirmed, kill, error, carried);
    }
    end.close(PidfdCloseReason.CONFIRMED);
    exit.close();
    if (roundFailure != null && !(roundFailure instanceof Error) && roundExceptionsReported.compareAndSet(false, true)) {
      diagnostics.attended("the TERM round of sandboxed process pid=" + process.pid() + " failed, and its end was confirmed: "
          + roundFailure);
    }
    if (stopFailure != null && !(stopFailure instanceof Error)) {
      diagnostics.attended("the stop of sandboxed process pid=" + process.pid() + " failed, and its end was confirmed: "
          + stopFailure);
    }
    SandboxCleanupIncompleteException incomplete = surfaced(error);
    if (error == null) {
      return incomplete;
    }
    if (stopFailure instanceof Error && stopFailure != error) {
      LaunchCleanup.suppressOnto(error, stopFailure);
    }
    if (incomplete != null) {
      LaunchCleanup.suppressOnto(error, incomplete);
    }
    return error;
  }

  private List<TaggedStep> stepsOfThisTurn(boolean confirmedBefore, boolean[] scannedAfterTheConfirmation) {
    if (!released) {
      released = true;
      return firstRelease(() -> controlPlaneRelay.ifPresent(ControlPlaneRelay::close), proxy::close,
          () -> session.close(outcome -> record(outcome, confirmedBefore, scannedAfterTheConfirmation)), reservation::close);
    }
    return proxyFailing ? List.of(new TaggedStep(SandboxResource.PROXY, proxy::close)) : List.of();
  }

  static List<TaggedStep> firstRelease(Runnable relay, Runnable proxy, Runnable sessionFiles, Runnable reservation) {
    return List.of(
        new TaggedStep(SandboxResource.CONTROL_PLANE, relay),
        new TaggedStep(SandboxResource.PROXY, proxy),
        new TaggedStep(SandboxResource.SESSION_FILES, sessionFiles),
        new TaggedStep(SandboxResource.RESERVATION, reservation)
    );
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

  private Throwable carrying(SandboxEndUnconfirmedException unconfirmed, KillAnswer kill, Error error, Throwable... failures) {
    if (kill.failed()) {
      unconfirmed.addSuppressed(new IllegalStateException("the kill of the sandbox's pid-namespace init " + end.initPid()
          + " through its pidfd " + kill.described()));
    }
    for (Throwable failure : failures) {
      if (failure != null && failure != error) {
        LaunchCleanup.suppressOnto(unconfirmed, failure);
      }
    }
    return error == null ? unconfirmed : LaunchCleanup.carried(error, unconfirmed);
  }

  private static Error firstError(Throwable... failures) {
    for (Throwable failure : failures) {
      if (failure instanceof Error error) {
        return error;
      }
    }
    return null;
  }

  private void record(SandboxEndScanOutcome outcome, boolean confirmedBefore, boolean[] scannedAfterTheConfirmation) {
    synchronized (scanLock) {
      scanOutcome = outcome;
      scanAfterConfirm = confirmedBefore;
      if (confirmedBefore) {
        scannedAfterTheConfirmation[0] = true;
        settleTheCarriers(outcome);
      }
    }
  }

  private void settleTheCarriers(SandboxEndScanOutcome outcome) {
    if (outcome.kind() == SandboxEndScanKind.CARRYING) {
      carriersLeft = true;
    } else if (outcome.kind() == SandboxEndScanKind.EMPTY) {
      carriersLeft = false;
    }
  }

  private void scanAgainAfterTheConfirmation(boolean scannedAfterTheConfirmation, CloseDiagnostics diagnostics) {
    synchronized (scanLock) {
      boolean pending = carriersLeft || scanOutcome.kind() == SandboxEndScanKind.CARRYING && !scanAfterConfirm;
      if (scannedAfterTheConfirmation || !pending) {
        return;
      }
      SandboxEndScanOutcome again = BwrapSession.scanOf(session.scan(), sessionId());
      settleTheCarriers(again);
      scanOutcome = again;
      scanAfterConfirm = true;
      if (again.kind() == SandboxEndScanKind.UNREADABLE) {
        diagnostics.attended("sandbox session " + sessionId() + ": the re-scan after the end could not read /proc: " + again.reason());
      }
    }
  }

  private SandboxEndUnconfirmedException unconfirmed(boolean confirmed) {
    synchronized (scanLock) {
      if (!confirmed) {
        SandboxEndUnconfirmedReason reason = end.initGone() && !exit.ended() ? SandboxEndUnconfirmedReason.OUTER_NOT_ENDED
            : SandboxEndUnconfirmedReason.INIT_NOT_ENDED;
        return new SandboxEndUnconfirmedException(sessionId(), process.pid(), end.initPid(), reason, scanOutcome);
      }
      if (carriersLeft) {
        return new SandboxEndUnconfirmedException(sessionId(), process.pid(), end.initPid(),
            SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT, scanOutcome);
      }
      return null;
    }
  }

  private void throwAfterTheDelivery(Throwable own, List<CollectedFailure> collected, CloseDiagnostics diagnostics) {
    if (own != null) {
      collected.forEach(failure -> LaunchCleanup.suppressOnto(own, failure.failure()));
      LaunchCleanup.throwIfPresent(own);
    }
    Throwable firstAttended = null;
    List<Throwable> unattended = new ArrayList<>();
    for (CollectedFailure failure : collected) {
      if (!failure.attended()) {
        unattended.add(failure.failure());
      } else {
        firstAttended = LaunchCleanup.carried(firstAttended, failure.failure());
      }
    }
    diagnostics.handOverUnattended(unattended);
    LaunchCleanup.throwIfPresent(firstAttended);
  }

  private String sessionId() {
    return String.valueOf(session.root()
        .getFileName());
  }

  private void stopTheRound(CloseDiagnostics diagnostics) {
    synchronized (stopping) {
      boolean begins = stopTheRequestAndClaimTheRound();
      stopThroughTheRound(termRound.get(), begins);
    }
  }

  private boolean stopTheRequestAndClaimTheRound() {
    synchronized (gracefulRequest) {
      boolean claimed;
      try {
        gracefulRequest.stop();
      } finally {
        claimed = termRound.compareAndSet(null, round);
      }
      return claimed;
    }
  }

  private void stopThroughTheRound(BeyondTheInit round, boolean begins) {
    if (exit.ended()) {
      return;
    }
    LaunchCleanup.runEach(
        () -> terminal.ifPresent(ManagedEmbeddedTerminal::beforeClose),
        () -> {
          if (begins) {
            ProcessTree.askTheFirstListing(round);
          }
          ProcessTree.forceWhatOutlivesTheRound(round, graceful(), LaunchCleanup.eachOf(end::killInit,
              () -> exit.signal(BackendSignal.KILL)));
        });
  }

  private void throwTheRoundsErrorOnce() {
    BeyondTheInit round = termRound.get();
    Throwable failure = round == null ? null : round.failure();
    if (failure instanceof Error && roundErrorTaken.compareAndSet(false, true)) {
      LaunchCleanup.throwIfPresent(failure);
    }
  }

  private Duration graceful() {
    return session.timeouts()
        .gracefulShutdown();
  }
}
