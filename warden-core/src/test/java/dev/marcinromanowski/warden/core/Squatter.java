package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;

record Squatter(Process process, String outcome) implements AutoCloseable {

  boolean bound() {
    return outcome.equals("SQUAT bound");
  }

  @Override
  public void close() throws IOException, InterruptedException {
    try (OutputStream input = process.getOutputStream()) {
      input.write('\n');
    } catch (IOException ended) {
      Thread.onSpinWait();
    }
    if (!process.waitFor(5, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      process.waitFor();
    }
  }
}
