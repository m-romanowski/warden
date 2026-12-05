package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

final class PerlKiller implements AutoCloseable {

  private final AtomicBoolean killing = new AtomicBoolean(true);
  private final AtomicInteger killed = new AtomicInteger();
  private final Thread killer;

  private PerlKiller(String marker) {
    killer = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          while (killing.get()) {
            perlsCarrying(marker)
                .filter(ProcessHandle::destroyForcibly)
                .forEach(_ -> killed.incrementAndGet());
          }
        });
  }

  static PerlKiller of(String marker) {
    return new PerlKiller(marker);
  }

  int killed() {
    return killed.get();
  }

  @Override
  public void close() throws InterruptedException {
    killing.set(false);
    killer.join();
  }

  static Stream<ProcessHandle> perlsCarrying(String marker) {
    return ProcessHandle.current()
        .children()
        .filter(child -> child.info()
            .command()
            .filter(command -> command.contains("perl"))
            .isPresent())
        .filter(child -> child.info()
            .arguments()
            .filter(arguments -> List.of(arguments)
                .contains(marker))
            .isPresent());
  }
}
