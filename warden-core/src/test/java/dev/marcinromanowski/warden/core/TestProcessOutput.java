package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

record TestProcessOutput(CompletableFuture<String> whole, ByteArrayOutputStream partial) {

  static TestProcessOutput of(Process process) {
    ByteArrayOutputStream partial = new ByteArrayOutputStream();
    return new TestProcessOutput(CompletableFuture.supplyAsync(() -> {
      try (InputStream stream = process.getInputStream()) {
        stream.transferTo(partial);
        return partial.toString(StandardCharsets.UTF_8);
      } catch (IOException unreadable) {
        throw new UncheckedIOException(unreadable);
      }
    }, TestProcesses.OUTPUT_READER), partial);
  }

  String readSoFar() {
    return partial.toString(StandardCharsets.UTF_8);
  }
}
