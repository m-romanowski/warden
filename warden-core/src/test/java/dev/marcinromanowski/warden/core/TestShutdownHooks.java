package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

final class TestShutdownHooks {

  private static final Duration HOOK_LIMIT = Duration.ofSeconds(20);

  private final List<Thread> added = new CopyOnWriteArrayList<>();

  MacOsSessionRegistry registry() {
    return new MacOsSessionRegistry(new ShutdownHooks(added::add, _ -> {}));
  }

  List<Thread> runEach() throws InterruptedException {
    List<Thread> hooks = List.copyOf(added);
    added.clear();
    for (Thread hook : hooks) {
      hook.start();
      hook.join(HOOK_LIMIT);
    }
    return hooks.stream()
        .filter(Thread::isAlive)
        .toList();
  }
}
