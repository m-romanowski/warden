package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

final class PerlStopper implements AutoCloseable {

  private final AtomicBoolean stopping = new AtomicBoolean(true);
  private final List<Long> stopped = new CopyOnWriteArrayList<>();
  private final Thread stopper;

  private PerlStopper(String marker) {
    stopper = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          while (stopping.get() && stopped.isEmpty()) {
            PerlKiller.perlsCarrying(marker)
                .findFirst()
                .ifPresent(this::stop);
          }
        });
  }

  static PerlStopper of(String marker) {
    return new PerlStopper(marker);
  }

  List<Long> stopped() {
    return List.copyOf(stopped);
  }

  private void stop(ProcessHandle perl) {
    List<String> stop = List.of("/bin/kill", "-STOP", Long.toString(perl.pid()));
    try {
      TestProcesses.awaitExit(TestProcesses.start(stop), Duration.ofSeconds(5), stop);
      stopped.add(perl.pid());
    } catch (IOException unexpected) {
      throw new UncheckedIOException(unexpected);
    }
  }

  @Override
  public void close() throws InterruptedException {
    stopping.set(false);
    stopper.join();
    stopped.forEach(pid -> ProcessHandle.of(pid)
        .ifPresent(perl -> perl.destroyForcibly()));
  }
}
