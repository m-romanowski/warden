package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

final class SandboxControlPlaneBindGuard implements AutoCloseable {

  private final LongSupplier treeRoot;
  private final int port;
  private final Runnable onViolation;
  private final GuardReports reports;
  private final PortListeners listeners;
  private final GuardClock clock;
  private final GuardActs acts;
  private final SandboxTimeouts timeouts;
  private final ScheduledExecutorService executor;
  private final Object decision = new Object();
  private long blindSinceNanos;
  private boolean blind;
  private boolean closed;
  private boolean acting;
  private boolean stopped;
  private boolean blindAct;
  private Thread afterTheDestroy;
  private Thread lastUserQuery;
  private CompletableFuture<String> lastUsers;
  private final AtomicBoolean destroyClaimed = new AtomicBoolean();
  private final CompletableFuture<Optional<Throwable>> destroyed = new CompletableFuture<>();
  private volatile long lastReportDue;
  private final CountDownLatch guardStopped = new CountDownLatch(1);
  private final Optional<SessionOutbox> ownOutbox;

  private SandboxControlPlaneBindGuard(
      LongSupplier treeRoot,
      int port,
      Runnable onViolation,
      GuardOutlet outlet,
      PortListeners listeners,
      SandboxTimeouts timeouts,
      GuardSeams seams
  ) {
    this.clock = seams.clock();
    this.acts = seams.acts();
    this.treeRoot = treeRoot;
    this.port = port;
    this.onViolation = onViolation;
    this.reports = new GuardReports(outlet.sinks());
    this.ownOutbox = outlet.owned();
    this.listeners = listeners;
    this.timeouts = timeouts;
    this.executor = Executors.newSingleThreadScheduledExecutor(polls -> acts.thread("warden-sandbox-control-plane-bind-guard", polls));
  }

  static SandboxControlPlaneBindGuard start(
      Process process,
      int expectedPort,
      Runnable onViolation,
      Consumer<String> diagnostics,
      PortListeners listeners,
      Duration pollInterval,
      Duration blindLimit
  ) {
    return start(process, expectedPort, onViolation, diagnostics, listeners, SandboxTimeouts.defaults()
        .withBindGuardPollInterval(pollInterval)
        .withBindGuardBlindLimit(blindLimit));
  }

  static SandboxControlPlaneBindGuard start(
      Process process,
      int expectedPort,
      Runnable onViolation,
      Consumer<String> diagnostics,
      PortListeners listeners,
      SandboxTimeouts timeouts
  ) {
    return start(process, expectedPort, onViolation, diagnostics, listeners, timeouts, GuardSeams.SYSTEM);
  }

  static SandboxControlPlaneBindGuard start(
      Process process,
      int expectedPort,
      Runnable onViolation,
      Consumer<String> diagnostics,
      PortListeners listeners,
      SandboxTimeouts timeouts,
      GuardSeams seams
  ) {
    SessionOutbox outbox = SessionOutbox.handedOver(Preconditions.nonNull(diagnostics, "diagnostics"),
        Preconditions.nonNull(timeouts, "timeouts"));
    return start(pidOf(process), expectedPort, onViolation, new GuardOutlet(outbox.guardSinks(), Optional.of(outbox)), listeners,
        timeouts, seams);
  }

  static SandboxControlPlaneBindGuard start(
      Process process,
      int expectedPort,
      Runnable onViolation,
      GuardSinks sinks,
      PortListeners listeners,
      SandboxTimeouts timeouts
  ) {
    return start(process, expectedPort, onViolation, sinks, listeners, timeouts, GuardSeams.SYSTEM);
  }

  static SandboxControlPlaneBindGuard start(
      Process process,
      int expectedPort,
      Runnable onViolation,
      GuardSinks sinks,
      PortListeners listeners,
      SandboxTimeouts timeouts,
      GuardSeams seams
  ) {
    return start(pidOf(process), expectedPort, onViolation, new GuardOutlet(Preconditions.nonNull(sinks, "sinks"), Optional.empty()),
        listeners, timeouts, seams);
  }

  private static SandboxControlPlaneBindGuard start(
      LongSupplier treeRoot,
      int expectedPort,
      Runnable onViolation,
      GuardOutlet outlet,
      PortListeners listeners,
      SandboxTimeouts timeouts,
      GuardSeams seams
  ) {
    SandboxControlPlaneBindGuard guard = new SandboxControlPlaneBindGuard(
        Preconditions.nonNull(treeRoot, "treeRoot"),
        expectedPort,
        Preconditions.nonNull(onViolation, "onViolation"),
        outlet,
        Preconditions.nonNull(listeners, "listeners"),
        Preconditions.nonNull(timeouts, "timeouts"),
        Preconditions.nonNull(seams, "seams")
    );
    long interval = timeouts.bindGuardPollInterval()
        .toNanos();
    try {
      guard.executor.scheduleWithFixedDelay(guard::poll, interval, interval, TimeUnit.NANOSECONDS);
    } catch (Throwable startFailure) {
      LaunchCleanup.releaseOnto(startFailure, guard.executor::shutdownNow, guard.reports::end,
          () -> guard.ownOutbox.ifPresent(SessionOutbox::torndown));
      throw startFailure;
    }
    return guard;
  }

  static SandboxControlPlaneBindGuard guarding(
      LongSupplier treeRoot,
      int expectedPort,
      Runnable onViolation,
      GuardSinks sinks,
      PortListeners listeners,
      SandboxTimeouts timeouts
  ) {
    return start(treeRoot, expectedPort, onViolation, new GuardOutlet(Preconditions.nonNull(sinks, "sinks"), Optional.empty()),
        listeners, timeouts, GuardSeams.SYSTEM);
  }

  private static LongSupplier pidOf(Process process) {
    return Preconditions.nonNull(process, "process")::pid;
  }

  @Override
  public void close() {
    boolean actedOn;
    boolean alreadyClosing;
    synchronized (decision) {
      alreadyClosing = closed;
      closed = true;
      actedOn = acting;
    }
    boolean interrupted = Thread.interrupted();
    if (alreadyClosing) {
      interrupted |= waitThrough(() -> {
        guardStopped.await();
        return true;
      });
      restore(interrupted);
      return;
    }
    long closeStart = clock.nanoTime();
    Throwable closeActFailure = null;
    try {
      long stopBy;
      if (actedOn) {
        executor.shutdown();
        Thread query = cutTheLastUserQuery();
        Destroy destroy = destroyOnce();
        closeActFailure = destroy.failureOfThisThread();
        boolean setByTheCaller = timeouts.bindGuardCloseWait()
            .isPresent();
        long setBy = closeStart + timeouts.effectiveBindGuardCloseWait()
            .toNanos();
        interrupted |= setByTheCaller ? awaitTheDestroysReports(setBy) : waitThrough(() -> {
          reports.awaitFinishing();
          return true;
        });
        long handedOver = clock.nanoTime();
        long delivery = SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE.toNanos();
        long closeBy = setByTheCaller ? setBy : handedOver + delivery;
        long queryBy = setByTheCaller ? setBy : (lastReportDue - handedOver > 0 ? lastReportDue : handedOver) + delivery;
        interrupted |= query != null && waitThrough(() -> query.join(left(queryBy)));
        stopBy = closeBy;
      } else {
        stopAsking();
        reports.finish();
        stopBy = Math.min(closeStart + timeouts.effectiveBindGuardCloseWait()
            .toNanos(), clock.nanoTime() + SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE.toNanos());
      }
      interrupted |= stopWhatStillRuns(stopBy);
      interrupted |= ownOutbox.isPresent() && waitThrough(() -> ownOutbox.get()
          .awaitDrained(left(stopBy)));
    } finally {
      guardStopped.countDown();
    }
    restore(interrupted);
    LaunchCleanup.throwIfPresent(closeActFailure);
  }

  private static void restore(boolean interrupted) {
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private Thread cutTheLastUserQuery() {
    Thread query;
    CompletableFuture<String> users;
    synchronized (decision) {
      query = lastUserQuery;
      users = lastUsers;
    }
    if (users != null) {
      users.complete("The kernel's last user of this socket was not read before the guard closed.");
    }
    if (query != null) {
      query.interrupt();
    }
    return query;
  }

  private Destroy destroyOnce() {
    if (destroyClaimed.compareAndSet(false, true)) {
      Throwable failure = null;
      try {
        onViolation.run();
      } catch (Throwable thrown) {
        failure = thrown;
      }
      lastReportDue = lastReportDueAfterTheDestroyAt(clock.nanoTime());
      destroyed.complete(Optional.ofNullable(failure));
      return new Destroy(failure, true);
    }
    return new Destroy(destroyed.join()
        .orElse(null), false);
  }

  private long lastReportDueAfterTheDestroyAt(long destroyedNanos) {
    synchronized (decision) {
      if (blindAct) {
        return destroyedNanos;
      }
    }
    return destroyedNanos + timeouts.bindGuardStillListeningWait()
        .toNanos() + timeouts.bindGuardQueryTimeout()
        .toNanos();
  }

  private boolean closing() {
    synchronized (decision) {
      return closed;
    }
  }

  private Destroy theClosesDestroy() {
    return new Destroy(destroyed.join()
        .orElse(null), false);
  }

  private boolean awaitTheDestroysReports(long closeBy) {
    long reportsBy = closeBy - Math.min(SandboxTimeouts.BIND_GUARD_DELIVERY_ALLOWANCE.toNanos(), timeouts.effectiveBindGuardCloseWait()
        .toNanos());
    boolean[] came = {false};
    boolean interrupted = waitThrough(() -> came[0] = reports.awaitFinishing(reportsBy));
    if (!came[0]) {
      reports.finishWith(this::cutShortLine);
    }
    return interrupted;
  }

  private String cutShortLine(boolean actReported) {
    long closeWait = timeouts.effectiveBindGuardCloseWait()
        .toMillis();
    String dropped = " within the bind guard close wait of " + closeWait + " ms, so the close dropped ";
    if (blindAct) {
      return "control-plane bind guard had no answer from netstat about port " + port + " until its blind limit and"
          + destroyed(destroyedFailure()) + ", but its report had not arrived" + dropped + "it.";
    }
    if (actReported) {
      return "control-plane bind guard's report after the destroy of the process tree of pid=" + treeRoot.getAsLong()
          + " had not arrived" + dropped + "it.";
    }
    return "control-plane bind guard found port " + port + " bound outside loopback and" + destroyed(destroyedFailure())
        + ", but its reports had not arrived" + dropped + "them.";
  }

  private Throwable destroyedFailure() {
    return destroyed.getNow(Optional.empty())
        .orElse(null);
  }

  private String destroyed(Throwable failure) {
    if (failure == null) {
      return " destroyed the process tree of pid=" + treeRoot.getAsLong();
    }
    return " could not destroy the process tree of pid=" + treeRoot.getAsLong() + ": " + failure;
  }

  private boolean stopWhatStillRuns(long stopBy) {
    Thread after;
    synchronized (decision) {
      stopped = true;
      after = afterTheDestroy;
    }
    if (after != null) {
      after.interrupt();
    }
    boolean interrupted = false;
    if (after != null) {
      interrupted = waitThrough(() -> after.join(left(stopBy)));
    }
    stopAsking();
    interrupted |= waitThrough(() -> executor.awaitTermination(left(stopBy)
        .toNanos(), TimeUnit.NANOSECONDS));
    reports.end();
    ownOutbox.ifPresent(SessionOutbox::torndown);
    return interrupted;
  }

  private Duration left(long deadlineNanos) {
    return clock.left(deadlineNanos);
  }

  private static boolean waitThrough(InterruptibleWait wait) {
    boolean interrupted = false;
    while (true) {
      try {
        wait.done();
        return interrupted;
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
  }

  private boolean actsOnIt(boolean blindLimit, String decisionLine) {
    synchronized (decision) {
      if (closed) {
        return false;
      }
      reports.offer(decisionLine);
      acting = true;
      blindAct = blindLimit;
      return true;
    }
  }

  boolean running() {
    return !executor.isShutdown();
  }

  boolean asking() {
    synchronized (decision) {
      return !closed && !acting && running();
    }
  }

  private void stopAsking() {
    executor.shutdownNow();
  }

  private void poll() {
    UnattendedDiagnostics.handToThread(this::askAndJudge);
  }

  private void askAndJudge() {
    List<PortListener> answer;
    try {
      answer = listeners.listeningOn(port);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return;
    } catch (Throwable failure) {
      noAnswer(failure);
      return;
    }
    answered();
    judge(answer);
  }

  private void answered() {
    if (blind) {
      blind = false;
      reports.offerRepeating("control-plane bind guard answers again about port " + port + ", "
          + Duration.ofNanos(System.nanoTime() - blindSinceNanos)
              .toMillis() + " ms after its first failed query.");
    }
  }

  private void judge(List<PortListener> answer) {
    List<PortListener> outsideLoopback = answer.stream()
        .filter(listener -> !listener.check()
            .safe())
        .toList();
    if (outsideLoopback.isEmpty()) {
      return;
    }
    CompletableFuture<String> users = new CompletableFuture<>();
    Throwable notAsked;
    Destroy[] destroy = {null};
    boolean actedOn = false;
    boolean[] reportThreadOwnsTheHandOver = {false};
    try {
      synchronized (decision) {
        if (!actsOnIt(false, "control-plane port " + port + " is bound to a non-loopback address. SBPL cannot restrict a"
            + " bind/inbound grant to the loopback interface by itself, so this is enforced independently. Listening outside"
            + " loopback: " + described(outsideLoopback) + ".")) {
          return;
        }
        actedOn = true;
        lastUsers = users;
        notAsked = startTheLastUserQuery(users);
      }
      LaunchCleanup.runEach(
          acts::acted,
          () -> awaitLastUsers(users),
          () -> destroy[0] = closing() ? theClosesDestroy() : destroyOnce(),
          () -> reports.offerActReport("control-plane bind guard acted on port " + port + "." + destroying(destroy[0].failure())
              + " " + users.getNow("The kernel's last user of this socket was not read in time.")),
          () -> reportThreadOwnsTheHandOver[0] = reportWhatStillListens(destroy[0].failure() == null),
          this::stopAsking,
          () -> LaunchCleanup.throwIfPresent(notAsked),
          () -> LaunchCleanup.throwIfPresent(destroy[0].failureOfThisThread())
      );
    } finally {
      if (actedOn && !reportThreadOwnsTheHandOver[0]) {
        reports.finish();
      }
    }
  }

  private Throwable startTheLastUserQuery(CompletableFuture<String> users) {
    try {
      Thread query = acts.thread("warden-sandbox-control-plane-bind-guard-last-user", () -> {
        try {
          users.complete(lastUsersSentence(listeners.lastUsersOf(port)));
        } catch (Throwable failure) {
          users.complete("The kernel's last user of this socket could not be read: " + failure + ".");
        }
      });
      query.start();
      lastUserQuery = query;
      return null;
    } catch (Throwable failure) {
      users.complete("The kernel's last user of this socket could not be asked: " + failure + ".");
      return failure;
    }
  }

  private String destroying(Throwable failure) {
    if (failure == null) {
      return " Destroying the process tree of pid=" + treeRoot.getAsLong() + ".";
    }
    return " Destroying the process tree of pid=" + treeRoot.getAsLong() + " failed, so that tree may still be running: " + failure + ".";
  }

  private void awaitLastUsers(CompletableFuture<String> users) {
    try {
      users.get(timeouts.bindGuardLastUserWait()
          .toNanos(), TimeUnit.NANOSECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    } catch (ExecutionException | TimeoutException notInTime) {
      return;
    }
  }

  private static String lastUsersSentence(List<Long> users) {
    if (users.isEmpty()) {
      return "The kernel names no last user of this socket.";
    }
    return "The kernel's last user of this socket was pid " + CappedList.joined(users.stream()
        .map(String::valueOf)
        .toList(), ", pid ") + ".";
  }

  private boolean reportWhatStillListens(boolean treeDestroyed) {
    Thread after = acts.thread("warden-sandbox-control-plane-bind-guard-after", () -> {
      try {
        long due = lastReportDue;
        Thread.sleep(clock.left(due - timeouts.bindGuardQueryTimeout()
            .toNanos()));
        reports.offer(ScopedValue.where(QueryDeadline.FIXED, due)
            .call(() -> whatStillListens(treeDestroyed)));
      } catch (Throwable failure) {
        reports.offer("control-plane port " + port + " after the destroy could not be read: " + failure + ".");
      } finally {
        reports.finish();
      }
    });
    synchronized (decision) {
      if (stopped) {
        return false;
      }
      after.start();
      afterTheDestroy = after;
      return true;
    }
  }

  private String whatStillListens(boolean treeDestroyed) throws Exception {
    List<PortListener> left = listeners.listeningOn(port)
        .stream()
        .filter(listener -> !listener.check()
            .safe())
        .toList();
    if (left.isEmpty()) {
      return "control-plane port " + port + " after the destroy: nothing listens outside loopback.";
    }
    if (!treeDestroyed) {
      return "control-plane port " + port + " after the destroy: a listener outside loopback still listens, and the destroy"
          + " failed, so the process tree may still hold it. Listening outside loopback: " + described(left) + ".";
    }
    return "control-plane port " + port + " after the destroy: a listener outside loopback still listens, outside the process"
        + " tree and left running. Listening outside loopback: " + described(left) + ".";
  }

  private static String described(List<PortListener> listeners) {
    return CappedList.joined(listeners.stream()
        .map(listener -> "(" + listener.check()
            .description() + ")")
        .toList(), ", ");
  }

  private void noAnswer(Throwable failure) {
    if (!blind) {
      blind = true;
      blindSinceNanos = System.nanoTime();
      reports.offerRepeating("control-plane bind guard has no answer from netstat about port " + port + ": " + failure
          + ". It keeps asking, and destroys the process tree of pid=" + treeRoot.getAsLong() + " at its first failed query "
          + timeouts.bindGuardBlindLimit()
              .toMillis() + " ms or more after this one, unless one answers before.");
      return;
    }
    Duration blindFor = Duration.ofNanos(System.nanoTime() - blindSinceNanos);
    if (blindFor.compareTo(timeouts.bindGuardBlindLimit()) < 0 || !actsOnIt(true, "control-plane bind guard had no answer"
        + " from netstat about port " + port + " for " + blindFor.toMillis() + " ms, the last failure being " + failure
        + ", so it cannot tell where that port is bound.")) {
      return;
    }
    Destroy[] destroy = {null};
    try {
      LaunchCleanup.runEach(
          acts::acted,
          () -> destroy[0] = closing() ? theClosesDestroy() : destroyOnce(),
          () -> reports.offerActReport("control-plane bind guard acted on port " + port + "."
              + destroying(destroy[0].failure())),
          this::stopAsking,
          () -> LaunchCleanup.throwIfPresent(destroy[0].failureOfThisThread())
      );
    } finally {
      reports.finish();
    }
  }
}
