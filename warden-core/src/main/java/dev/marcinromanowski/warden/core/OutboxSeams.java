package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;
import java.util.function.Function;

record OutboxSeams(OutboxClock clock, Function<Runnable, Thread> drainers, Function<Runnable, Thread> failureThreads,
    Consumer<String> claimed, Consumer<String> returned, Consumer<Throwable> defects) {

  static final String DELIVERY_THREAD = "warden-session-diagnostics";
  static final OutboxSeams SYSTEM = new OutboxSeams(OutboxClock.SYSTEM,
      drain -> Thread.ofVirtual()
          .name(DELIVERY_THREAD)
          .unstarted(drain),
      failures -> SandboxThreads.namedDaemonThread("warden-diagnostics-failure", failures), _ -> {}, _ -> {},
      defect -> DiagnosticsThread.ofThisLoader()
          .fail(defect));
}
