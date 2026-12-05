package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class MacOsLaunchLatencyBenchmarkTest {

  private static final int WARM_UP = 1;
  private static final int LAUNCHES = 50;
  private static final Duration LIMIT = Duration.ofSeconds(30);

  @TempDir
  private Path scratchParameter;

  @Test
  void launchOfTrueTakesThisLongFromTheCallToTheStartAndToTheClose() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.macOs());
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(scratch)
        .workingDirectory(scratch.toFile())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();
    List<Long> launched = new ArrayList<>();
    List<Long> closed = new ArrayList<>();

    for (int round = 0; round < WARM_UP + LAUNCHES; round++) {
      long start = System.nanoTime();
      Optional<Integer> exit;
      long started;
      try (SandboxedProcess process = launcher.launch(request)) {
        started = System.nanoTime();
        process.waitFor(LIMIT);
        exit = process.exitCode();
      }
      long ended = System.nanoTime();
      assertThat(exit)
          .contains(0);
      if (round >= WARM_UP) {
        launched.add(started - start);
        closed.add(ended - start);
      }
    }
    System.out.println("LATENCY launch median " + millis(launched, 50) + " p95 " + millis(launched, 95) + " launch-to-close median "
        + millis(closed, 50) + " p95 " + millis(closed, 95) + " ms over " + LAUNCHES);
    System.out.println("LATENCY launch raw " + launched);
    System.out.println("LATENCY close raw " + closed);
  }

  private static String millis(List<Long> samples, int percentile) {
    List<Long> sorted = samples.stream()
        .sorted()
        .toList();
    int index = (int) Math.ceil(percentile / 100.0 * sorted.size()) - 1;
    return String.format("%.1f", sorted.get(Math.max(0, index)) / 1_000_000.0);
  }
}
