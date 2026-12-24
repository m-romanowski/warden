package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

final class ControlPlaneExchanges {

  private final Set<ControlPlaneExchange> running = new HashSet<>();
  private boolean over;

  void started(ControlPlaneExchange exchange) {
    if (!kept(exchange)) {
      exchange.cut();
    }
  }

  void ended(ControlPlaneExchange exchange) {
    exchange.end();
    forget(exchange);
  }

  void cutWhatRunsAfter(Duration drain) {
    leftAfter(drain)
        .forEach(ControlPlaneExchange::cut);
  }

  private synchronized boolean kept(ControlPlaneExchange exchange) {
    return !over && running.add(exchange);
  }

  private synchronized void forget(ControlPlaneExchange exchange) {
    running.remove(exchange);
    notifyAll();
  }

  private synchronized List<ControlPlaneExchange> leftAfter(Duration drain) {
    long deadline = System.nanoTime() + drain.toNanos();
    for (long left = drain.toNanos(); !running.isEmpty() && left > 0; left = deadline - System.nanoTime()) {
      try {
        TimeUnit.NANOSECONDS.timedWait(this, left);
      } catch (InterruptedException _) {
        continue;
      }
    }
    over = true;
    return List.copyOf(running);
  }
}
