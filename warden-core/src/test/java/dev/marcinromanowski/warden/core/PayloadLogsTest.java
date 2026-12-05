package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PayloadLogsTest {

  private static final Duration WINDOW = Duration.ofMillis(200);
  private static final Duration PAST_THE_WINDOW = Duration.ofMillis(300);
  private static final String MARKER = "PAYLOAD-READY";

  @TempDir
  Path tree;

  private Runnable sleepPastTheWindowThenWrite(Path log, String text) {
    return () -> {
      try {
        Thread.sleep(PAST_THE_WINDOW.toMillis());
        Files.writeString(log, text);
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    };
  }

  @Test
  void returnsOnceTheMarkerIsInTheLogInsideTheWindow() throws IOException {
    Path log = Files.writeString(tree.resolve("payload.log"), "starting\n" + MARKER + "\n");

    PayloadLogs.awaitMarker(log, MARKER, WINDOW, () -> {});

    assertThat(Files.readString(log))
        .contains(MARKER);
  }

  @Test
  void failsOnTheLastLogReadInsideTheWindowWhenTheMarkerLandsAfterIt() throws IOException {
    Path log = Files.writeString(tree.resolve("payload.log"), "starting\n");

    assertThatThrownBy(() -> PayloadLogs.awaitMarker(log, MARKER, WINDOW, sleepPastTheWindowThenWrite(log, MARKER)))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("starting");
  }

  @Test
  void returnsTheValueOnceTheMarkerIsInTheLogAndTheValueIsThere() throws IOException {
    Path log = Files.writeString(tree.resolve("payload.log"), MARKER + "\n");

    assertThat(PayloadLogs.awaitMarked(log, MARKER, WINDOW, () -> {}, () -> Optional.of("net:[4026532001]")))
        .isEqualTo("net:[4026532001]");
  }

  @Test
  void failsWithThePayloadOutputAndTheMissingValueWhenTheMarkerCameButTheValueNever() throws IOException {
    Path log = Files.writeString(tree.resolve("payload.log"), "running\n" + MARKER + "\n");

    assertThatThrownBy(() -> PayloadLogs.awaitMarked(log, MARKER, WINDOW, sleepPastTheWindowThenWrite(log, MARKER), Optional::empty))
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("running")
        .hasMessageContaining("Optional.empty");
  }

  @Test
  void failsWhenTheValueOnlyArrivesAfterTheWindow() throws IOException {
    Path log = Files.writeString(tree.resolve("payload.log"), MARKER + "\n");
    int[] asked = {0};

    assertThatThrownBy(() -> PayloadLogs.awaitMarked(
        log,
        MARKER,
        WINDOW,
        sleepPastTheWindowThenWrite(log, MARKER + "\n"),
        () -> asked[0]++ == 0 ? Optional.<String>empty() : Optional.of("late")
    ))
        .isInstanceOf(AssertionError.class);
    assertThat(asked[0])
        .isEqualTo(1);
  }
}
