package dev.marcinromanowski.warden.core;

import java.util.concurrent.TimeUnit;
import java.util.function.Function;

final class GuardReports {

  static final int KEPT_WHILE_BLOCKED = 16;

  private final GuardSinks sinks;
  private boolean finishing;
  private boolean ended;
  private boolean actReported;

  GuardReports(GuardSinks sinks) {
    this.sinks = Preconditions.nonNull(sinks, "sinks");
  }

  synchronized void offer(String report) {
    if (!ended) {
      sinks.event()
          .accept(report);
    }
  }

  synchronized void offerRepeating(String report) {
    if (!ended) {
      sinks.repeating()
          .accept(report);
    }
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

  synchronized void finishWith(Function<Boolean, String> lastGivenTheActReported) {
    offer(lastGivenTheActReported.apply(actReported));
    finishing = true;
    ended = true;
    notifyAll();
  }

  synchronized void end() {
    ended = true;
    finishing = true;
    notifyAll();
  }
}
