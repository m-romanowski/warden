package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class SessionSinkRouter implements Consumer<String> {

  private final Consumer<String> consumer;
  private final DiagnosticsThread daemon;
  private final Map<Thread, DiagnosticsClaim> claimants = new HashMap<>();
  private final Set<Thread> inPlace = new HashSet<>();
  private final HeldLines held = new HeldLines();
  private final DiagnosticsClaim otherThreads = new DiagnosticsClaim();
  private int runs;

  SessionSinkRouter(Consumer<String> consumer, DiagnosticsThread daemon) {
    this.consumer = Preconditions.nonNull(consumer, "consumer");
    this.daemon = Preconditions.nonNull(daemon, "daemon");
  }

  static SessionSinkRouter over(Consumer<String> consumer) {
    return new SessionSinkRouter(consumer, DiagnosticsThread.ofThisLoader());
  }

  @Override
  public void accept(String line) {
    if (heldForTheRun(line)) {
      return;
    }
    if (DiagnosticsThread.onHelperThread()) {
      daemon.deliver(() -> consumer.accept(line));
      return;
    }
    if (deliveredInPlace()) {
      consumer.accept(line);
      return;
    }
    UnattendedDiagnostics.handToThread(() -> consumer.accept(line));
  }

  <T> T inPlace(Supplier<T> body) {
    Thread thread = Thread.currentThread();
    boolean marked;
    synchronized (this) {
      marked = inPlace.add(thread);
    }
    try {
      return body.get();
    } finally {
      if (marked) {
        synchronized (this) {
          inPlace.remove(thread);
        }
      }
    }
  }

  private synchronized boolean deliveredInPlace() {
    return inPlace.contains(Thread.currentThread());
  }

  synchronized void claim() {
    runs++;
    claimants.computeIfAbsent(Thread.currentThread(), _ -> new DiagnosticsClaim())
        .hold();
  }

  List<Throwable> release() {
    List<DiagnosticLine> lines;
    synchronized (this) {
      DiagnosticsClaim claim = claimOfThisThread();
      runs--;
      if (!claim.releasedLast()) {
        return List.of();
      }
      claimants.remove(Thread.currentThread());
      lines = runs == 0 ? held.takeInArrivalOrder(Set.of(claim, otherThreads)) : held.takeInArrivalOrder(Set.of(claim));
      addDropped(held.takeDropped(claim), true, lines);
      if (runs == 0) {
        addDropped(held.takeDropped(otherThreads), false, lines);
      }
    }
    return delivered(lines);
  }

  private DiagnosticsClaim claimOfThisThread() {
    DiagnosticsClaim claim = claimants.get(Thread.currentThread());
    if (claim == null) {
      throw new IllegalStateException("this thread holds no claim on the session's diagnostics");
    }
    return claim;
  }

  private static void addDropped(int dropped, boolean attended, List<DiagnosticLine> lines) {
    if (dropped > 0) {
      lines.add(new DiagnosticLine(dropped + " diagnostics lines produced during this close were dropped at the cap of "
          + CloseDiagnosticsSeams.CAP, attended));
    }
  }

  private List<Throwable> delivered(List<DiagnosticLine> lines) {
    if (DiagnosticsThread.onHelperThread()) {
      daemon.deliver(() -> lines.forEach(line -> UnattendedDiagnostics.handToThread(() -> consumer.accept(line.text()))));
      return List.of();
    }
    return deliverHere(lines);
  }

  private List<Throwable> deliverHere(List<DiagnosticLine> lines) {
    boolean interrupted = Thread.interrupted();
    List<Throwable> failures = new ArrayList<>();
    try {
      for (DiagnosticLine line : lines) {
        deliver(line, failures);
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
    return failures;
  }

  private void deliver(DiagnosticLine line, List<Throwable> failures) {
    try {
      consumer.accept(line.text());
    } catch (Throwable failure) {
      if (line.attended()) {
        failures.add(failure);
      } else {
        UnattendedDiagnostics.handToThread(() -> daemon.fail(failure));
      }
    }
  }

  private synchronized boolean heldForTheRun(String line) {
    if (runs == 0) {
      return false;
    }
    DiagnosticsClaim claim = claimants.get(Thread.currentThread());
    if (claim != null) {
      held.add(claim, new DiagnosticLine(line, true));
      return true;
    }
    if (inPlace.contains(Thread.currentThread())) {
      return false;
    }
    held.add(otherThreads, new DiagnosticLine(line, false));
    return true;
  }
}
