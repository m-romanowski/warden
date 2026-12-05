package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class UnattendedDiagnosticsTest {

  @Test
  void handsTheConsumersFailureToTheThreadsHandlerAndReturnsWhenThatHandlerItselfThrows() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("a consumer that refuses the line");
    List<Throwable> handed = new CopyOnWriteArrayList<>();
    AtomicReference<Throwable> escaped = new AtomicReference<>();
    Thread writer = Thread.ofPlatform()
        .unstarted(() -> {
          UnattendedDiagnostics lines = new UnattendedDiagnostics(line -> {
            throw refused;
          });
          try {
            lines.accept("HTTP GET http://denied.example/ decision=DENY");
          } catch (Throwable thrown) {
            escaped.set(thrown);
          }
        });
    writer.setUncaughtExceptionHandler((thread, failure) -> {
      handed.add(failure);
      throw new IllegalStateException("a handler that fails itself");
    });
    writer.start();
    writer.join();

    assertThat(handed)
        .containsExactly(refused);
    assertThat(escaped)
        .hasNullValue();
  }
}
