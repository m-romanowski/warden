package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

final class BrokeredExchanges {

  private static final String THREAD_PREFIX = "warden-brokered-";

  private final ExchangeLines lines;
  private final Consumer<BrokeredState> beforeDecision;
  private final AtomicLong threadNumbers = new AtomicLong();
  private final Set<BrokeredExchange> open = ConcurrentHashMap.newKeySet();
  private final Set<Thread> alive = ConcurrentHashMap.newKeySet();

  BrokeredExchanges(ExchangeLines lines, Consumer<BrokeredState> beforeDecision) {
    this.lines = Preconditions.nonNull(lines, "lines");
    this.beforeDecision = Preconditions.nonNull(beforeDecision, "beforeDecision");
  }

  void beforeDecision(BrokeredState next) {
    beforeDecision.accept(next);
  }

  Thread start(String role, Runnable work) {
    Thread thread = Thread.ofVirtual()
        .name(THREAD_PREFIX + role + "-" + threadNumbers.incrementAndGet())
        .unstarted(() -> {
          try {
            work.run();
          } finally {
            alive.remove(Thread.currentThread());
          }
        });
    alive.add(thread);
    thread.start();
    return thread;
  }

  Thread startCounted(String role, BrokeredLiveCalls live, Runnable hookCode) {
    live.enter();
    return start(role, () -> {
      try {
        hookCode.run();
      } finally {
        live.ended();
      }
    });
  }

  boolean owns(Thread thread) {
    return alive.contains(thread);
  }

  boolean closing() {
    return lines.closing();
  }

  void opened(BrokeredExchange exchange) {
    open.add(exchange);
  }

  void released(BrokeredExchange exchange) {
    open.remove(exchange);
  }

  void closeEvery() {
    List<Runnable> endings = new ArrayList<>();
    List.copyOf(open)
        .forEach(exchange -> exchange.close(endings::add));
    LaunchCleanup.runEach(endings.toArray(Runnable[]::new));
  }

  List<Thread> aliveThreads() {
    return List.copyOf(alive);
  }
}
