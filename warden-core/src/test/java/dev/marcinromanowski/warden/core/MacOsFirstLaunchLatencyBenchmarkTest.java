package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class MacOsFirstLaunchLatencyBenchmarkTest {

  private static final int JVMS = 10;
  private static final int LARGE_VALUE_BYTES = 990_000;
  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final String REPORTED = "FIRST-LAUNCH ";

  @TempDir
  private Path scratchParameter;

  @Test
  void firstLaunchOfEachFreshJvmTakesThisLongWithTheProfileByTextAndByFileEachArmGoingTheWayItsNameSays() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<Long> small = new ArrayList<>();
    List<Long> large = new ArrayList<>();

    for (int jvm = 0; jvm < JVMS; jvm++) {
      small.add(firstLaunchInFreshJvm(scratch, "small", "-p", jvm));
      large.add(firstLaunchInFreshJvm(scratch, "large", "-f", jvm));
    }
    System.out.println("LATENCY first launch small median " + millis(small, 50) + " p95 " + millis(small, 95) + " large median "
        + millis(large, 50) + " p95 " + millis(large, 95) + " ms over " + JVMS + " JVMs each");
    System.out.println("LATENCY first launch small raw " + small);
    System.out.println("LATENCY first launch large raw " + large);

    assertThat(small)
        .hasSize(JVMS);
    assertThat(large)
        .hasSize(JVMS);
  }

  static void main(String[] arguments) throws IOException {
    boolean large = arguments.length > 0 && arguments[0].equals("large");
    Path root = Files.createTempDirectory("warden-first-launch-")
        .toRealPath();
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolve("launch.log")
            .toFile());
    if (large) {
      request.environment("FAKE_LARGE_VALUE", "a".repeat(LARGE_VALUE_BYTES));
    }
    SandboxLaunchRequest built = request.build();
    FlagNotingSeatbeltHost noting = new FlagNotingSeatbeltHost();
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), _ -> {}, noting,
        HostToolFacts.ON_MACOS);
    final long start = System.nanoTime();
    long started;
    Optional<Integer> exit;
    try (SandboxedProcess process = launcher.launch(built)) {
      started = System.nanoTime();
      process.waitFor(LIMIT);
      exit = process.exitCode();
    }
    Files.deleteIfExists(root.resolve("launch.log"));
    Files.deleteIfExists(root);
    System.out.println(REPORTED + (large ? "large" : "small") + " " + (started - start) + " exit " + exit.orElse(-1) + " flag "
        + noting.flag.get());
  }

  private static long firstLaunchInFreshJvm(Path scratch, String size, String flag, int jvm) {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "-XX:-UsePerfData", "--enable-native-access=ALL-UNNAMED", "-Djava.io.tmpdir=" + scratch, "-cp",
        System.getProperty("java.class.path"), MacOsFirstLaunchLatencyBenchmarkTest.class.getName(), size);
    SandboxExecResult result;
    try {
      result = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), LIMIT, command);
    } catch (IOException failed) {
      throw new IllegalStateException("JVM " + jvm + " did not start", failed);
    }
    String line = result.output()
        .lines()
        .filter(output -> output.startsWith(REPORTED + size + " "))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("JVM " + jvm + " reported no launch: " + result.output()));
    assertThat(line)
        .endsWith(" exit 0 flag " + flag);
    return Long.parseLong(line.split(" ")[2]);
  }

  private static String millis(List<Long> samples, int percentile) {
    List<Long> sorted = samples.stream()
        .sorted()
        .toList();
    int index = (int) Math.ceil(percentile / 100.0 * sorted.size()) - 1;
    return String.format("%.1f", sorted.get(Math.max(0, index)) / 1_000_000.0);
  }
}
