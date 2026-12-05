package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import java.util.function.Supplier;

final class PayloadLogs {

  private PayloadLogs() {
  }

  static void awaitMarker(Path logFile, String marker, Duration timeout, Runnable sleep) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(timeout);
    String observed = "";
    while (deadline.ahead()) {
      observed = Files.readString(logFile);
      if (observed.contains(marker)) {
        return;
      }
      sleep.run();
    }
    assertThat(observed)
        .contains(marker);
  }

  static <T> T awaitMarked(Path logFile, String marker, Duration timeout, Runnable sleep, Supplier<Optional<T>> pollValue)
      throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(timeout);
    PayloadObservation<T> observed = new PayloadObservation<>("", Optional.empty());
    while (deadline.ahead()) {
      String output = Files.readString(logFile);
      Optional<T> value = output.contains(marker) ? pollValue.get() : Optional.empty();
      if (value.isPresent()) {
        return value.get();
      }
      observed = new PayloadObservation<>(output, value);
      sleep.run();
    }
    assertThat(observed)
        .matches(seen -> seen.value()
            .isPresent());
    return observed.value()
        .orElseThrow();
  }
}
