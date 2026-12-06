package dev.marcinromanowski.warden.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class BoundaryAuditProcess {
  private BoundaryAuditProcess() {}

  static SandboxExecResult run(List<String> command, Path root, Duration deadline) throws Exception {
    Path log = root.resolve("boundary-harness.log");
    Process driver = TestProcesses.startLogging(command, log);
    try {
      boolean finished = driver.waitFor(deadline.toMillis(), TimeUnit.MILLISECONDS);
      if (!finished) {
        driver.destroy();
        if (!driver.waitFor(5, TimeUnit.SECONDS)) {
          driver.destroyForcibly();
          driver.waitFor(1, TimeUnit.SECONDS);
        }
      }
      String output = Files.readString(log);
      Path stage = root.resolve("boundary-stage.json");
      if (Files.exists(stage)) {
        output += "\nlast audit stage: " + Files.readString(stage);
      }
      if (!finished) {
        throw new IllegalStateException("Boundary audit exceeded " + deadline + ":\n" + output);
      }
      return new SandboxExecResult(driver.exitValue(), output);
    } finally {
      if (driver.isAlive()) {
        driver.destroyForcibly();
        driver.waitFor(1, TimeUnit.SECONDS);
      }
    }
  }
}
