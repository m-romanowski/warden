package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class JettyPoolThreads {

  private static final Duration SETTLE = Duration.ofSeconds(5);

  private JettyPoolThreads() {
  }

  static Set<String> names() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(Thread::isAlive)
        .map(Thread::getName)
        .filter(name -> name.startsWith("qtp") && name.contains("-"))
        .map(name -> name.substring(0, name.indexOf('-') + 1))
        .collect(Collectors.toSet());
  }

  static Set<String> startedSince(Set<String> before) {
    Set<String> started = names();
    started.removeAll(before);
    return started;
  }

  static List<Thread> liveIn(Set<String> pools) {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(Thread::isAlive)
        .filter(thread -> pools.stream()
            .anyMatch(pool -> thread.getName()
                .startsWith(pool)))
        .toList();
  }

  static void join(Set<String> pools, List<Thread> known) throws InterruptedException {
    long deadline = System.nanoTime() + SETTLE.toNanos();
    Set<Thread> threads = Stream.concat(known.stream(), liveIn(pools)
            .stream())
        .collect(Collectors.toSet());
    while (!threads.isEmpty()) {
      for (Thread thread : threads) {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) {
          return;
        }
        thread.join(Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
      }
      threads = Set.copyOf(liveIn(pools));
    }
  }
}
