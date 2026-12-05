package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

record CloseDiagnosticsSeams(Supplier<BufferedLines> ownLines, Function<Runnable, Thread> failureThreads, Consumer<String> entering) {

  static final int CAP = 1000;
  static final CloseDiagnosticsSeams SYSTEM = new CloseDiagnosticsSeams(() -> new BufferedLines(CAP),
      failures -> SandboxThreads.namedDaemonThread("warden-diagnostics-failure", failures), line -> {});
}
