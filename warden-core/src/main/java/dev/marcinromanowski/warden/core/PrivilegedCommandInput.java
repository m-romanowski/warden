package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

record PrivilegedCommandInput(Optional<Thread> writer, AtomicBoolean writtenAndClosed, AtomicReference<Throwable> failure) {

  static PrivilegedCommandInput start(Process process, String text) {
    AtomicBoolean writtenAndClosed = new AtomicBoolean();
    AtomicReference<Throwable> failure = new AtomicReference<>();
    if (text.isEmpty()) {
      write(process, text, writtenAndClosed, failure);
      return new PrivilegedCommandInput(Optional.empty(), writtenAndClosed, failure);
    }
    Thread writer = new Thread(() -> write(process, text, writtenAndClosed, failure), "warden-privileged-input");
    writer.setDaemon(true);
    writer.start();
    return new PrivilegedCommandInput(Optional.of(writer), writtenAndClosed, failure);
  }

  Optional<IOException> brokenAfter(Duration timeout) {
    if (writer.isPresent() && !ThreadJoin.endedWithinThroughInterrupts(writer.get(), timeout)) {
      return Optional.of(new IOException("The input was not taken within " + timeout + " of the command's end"));
    }
    if (writtenAndClosed.get()) {
      return Optional.empty();
    }
    return Optional.of(failure.get() instanceof IOException refused ? refused
        : new IOException("The input was not written to its end", failure.get()));
  }

  private static void write(Process process, String text, AtomicBoolean writtenAndClosed, AtomicReference<Throwable> failure) {
    try {
      try (var sink = process.getOutputStream()) {
        sink.write(text.getBytes(StandardCharsets.UTF_8));
      }
      writtenAndClosed.set(true);
    } catch (IOException | RuntimeException | Error e) {
      failure.set(e);
    }
  }
}
