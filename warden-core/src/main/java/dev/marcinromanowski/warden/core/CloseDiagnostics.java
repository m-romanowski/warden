package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

final class CloseDiagnostics implements LineSink, Consumer<String> {

  private final Consumer<String> consumer;
  private final CloseDiagnosticsSeams seams;
  private final Map<Thread, BufferedLines> own = new HashMap<>();
  private BufferedLines shared = new BufferedLines(CloseDiagnosticsSeams.CAP);
  private int closers;

  private CloseDiagnostics(Consumer<String> consumer, CloseDiagnosticsSeams seams) {
    this.consumer = consumer;
    this.seams = seams;
  }

  static CloseDiagnostics over(Consumer<String> consumer) {
    return new CloseDiagnostics(Preconditions.nonNull(consumer, "consumer"), CloseDiagnosticsSeams.SYSTEM);
  }

  static CloseDiagnostics over(Consumer<String> consumer, CloseDiagnosticsSeams seams) {
    return new CloseDiagnostics(Preconditions.nonNull(consumer, "consumer"), seams);
  }

  @Override
  public void accept(String line) {
    attended(line);
  }

  @Override
  public void attended(String line) {
    route(new DiagnosticLine(line, true));
  }

  @Override
  public void unattended(String line) {
    route(new DiagnosticLine(line, false));
  }

  private void route(DiagnosticLine line) {
    seams.entering()
        .accept(line.text());
    if (buffered(line)) {
      return;
    }
    if (line.attended()) {
      consumer.accept(line.text());
    } else {
      UnattendedDiagnostics.handToThread(() -> consumer.accept(line.text()));
    }
  }

  private synchronized boolean buffered(DiagnosticLine line) {
    if (closers == 0) {
      return false;
    }
    BufferedLines mine = own.get(Thread.currentThread());
    if (mine == null) {
      shared.add(new DiagnosticLine(line.text(), false));
      return true;
    }
    mine.add(line);
    return true;
  }

  void enter() {
    BufferedLines mine = seams.ownLines()
        .get();
    Thread closer = Thread.currentThread();
    synchronized (this) {
      assert !own.containsKey(closer) : "a close entered the diagnostics buffer twice on " + closer;
      own.put(closer, mine);
      closers++;
    }
  }

  List<CollectedFailure> leaveAndDeliver() {
    BufferedLines mine;
    BufferedLines last = null;
    synchronized (this) {
      mine = own.remove(Thread.currentThread());
      closers--;
      if (closers == 0) {
        last = shared;
        shared = new BufferedLines(CloseDiagnosticsSeams.CAP);
      }
    }
    boolean interrupted = Thread.interrupted();
    List<CollectedFailure> collected = new ArrayList<>();
    try {
      deliverEach(mine, true, collected);
      if (last != null) {
        deliverEach(last, false, collected);
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
    return collected;
  }

  private void deliverEach(BufferedLines lines, boolean ownOverflowAttended, List<CollectedFailure> collected) {
    if (lines == null) {
      return;
    }
    for (DiagnosticLine line : lines.lines()) {
      deliver(line, collected);
    }
    if (lines.dropped() > 0) {
      deliver(new DiagnosticLine(lines.dropped() + " diagnostics lines produced during this close were dropped at the cap of "
          + CloseDiagnosticsSeams.CAP, ownOverflowAttended), collected);
    }
  }

  private void deliver(DiagnosticLine line, List<CollectedFailure> collected) {
    try {
      consumer.accept(line.text());
    } catch (Throwable failure) {
      collected.add(new CollectedFailure(failure, line.attended()));
    }
  }

  void handOverUnattended(List<Throwable> unattended) {
    if (unattended.isEmpty()) {
      return;
    }
    Throwable first = unattended.getFirst();
    unattended.subList(1, unattended.size())
        .forEach(next -> LaunchCleanup.suppressOnto(first, next));
    try {
      seams.failureThreads()
          .apply(() -> LaunchCleanup.throwIfPresent(first))
          .start();
    } catch (Throwable unstarted) {
      UnattendedDiagnostics.handToThread(() -> LaunchCleanup.throwIfPresent(first));
    }
  }
}
