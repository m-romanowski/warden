package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;

final class GuardReports {

  static final int KEPT_WHILE_BLOCKED = 16;

  private final Consumer<String> diagnostics;
  private final Deque<String> waiting = new ArrayDeque<>();
  private final Thread deliverer;
  private int dropped;
  private boolean finishing;
  private boolean ended;
  private boolean actReported;

  GuardReports(Consumer<String> diagnostics) {
    this(diagnostics, GuardActs.SYSTEM);
  }

  GuardReports(Consumer<String> diagnostics, GuardActs threads) {
    this.diagnostics = diagnostics;
    this.deliverer = threads.thread("warden-sandbox-control-plane-bind-guard-reports", this::deliver);
    this.deliverer.start();
  }

  synchronized void offer(String report) {
    if (ended) {
      return;
    }
    if (waiting.size() == KEPT_WHILE_BLOCKED) {
      waiting.removeFirst();
      dropped++;
    }
    waiting.addLast(report);
    notifyAll();
  }

  synchronized void offerActReport(String report) {
    offer(report);
    actReported = true;
  }

  synchronized void finish() {
    finishing = true;
    notifyAll();
  }

  synchronized void awaitFinishing() throws InterruptedException {
    while (!finishing) {
      wait();
    }
  }

  synchronized boolean awaitFinishing(long deadlineNanos) throws InterruptedException {
    while (!finishing) {
      long left = deadlineNanos - System.nanoTime();
      if (left <= 0) {
        return false;
      }
      TimeUnit.NANOSECONDS.timedWait(this, left);
    }
    return true;
  }

  boolean awaitDelivered(Duration limit) throws InterruptedException {
    if (Thread.currentThread() == deliverer) {
      return false;
    }
    return deliverer.join(limit);
  }

  synchronized void finishWith(Function<Boolean, String> lastGivenTheActReported) {
    offer(lastGivenTheActReported.apply(actReported));
    finishing = true;
    ended = true;
    notifyAll();
  }

  synchronized void end() {
    ended = true;
    finishing = true;
    waiting.clear();
    notifyAll();
  }

  private void deliver() {
    while (true) {
      String next = next();
      if (next == null) {
        return;
      }
      UnattendedDiagnostics.handToThread(() -> diagnostics.accept(next));
    }
  }

  private synchronized String next() {
    while (waiting.isEmpty()) {
      if (finishing) {
        return null;
      }
      try {
        wait();
      } catch (InterruptedException _) {
        finishing = true;
      }
    }
    String report = waiting.removeFirst();
    if (dropped == 0) {
      return report;
    }
    String withDropped = dropped + " earlier bind guard reports were dropped while the consumer was blocked. " + report;
    dropped = 0;
    return withDropped;
  }
}
