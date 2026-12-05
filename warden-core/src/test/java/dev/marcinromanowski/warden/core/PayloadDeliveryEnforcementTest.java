package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.IntPredicate;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadDeliveryEnforcementTest {

  private static final String DECOY = PayloadParityProbe.DECOY;
  private static final int VALUE_BYTES = 100_000;
  private static final int SLOW_BRIDGE_VALUES = 4;
  private static final Duration SLOW_BRIDGE = Duration.ofSeconds(9);
  private static final long SLOW_BRIDGE_BOUND_MILLIS = 20_000;
  private static final int FILE_SIZE_VALUES = 15;
  private static final long SOFT_FILE_SIZE_BYTES = 1L << 20;
  private static final int DASH_BLOCK_BYTES = 512;
  private static final int SCALE_VALUES = 45;
  private static final int SCALE_VALUE_BYTES = 120_000;
  private static final long RAISED_STACK_KIB = 64 * 1024;
  private static final long KILLED_BOUND_MILLIS = 10_000;
  private static final int INTERRUPT_VALUES = 4;
  private static final int KERNEL_STRING_LIMIT = 131_072;
  private static final int LARGEST_TOTAL_SEARCHED = 2 << 20;
  private static final int CHUNK = 100_000;
  private static final String TOO_LARGE = "Argument list too long";
  private static final String CALLER_MARKER = "CALLER_MARKER";
  private static final String LONGEST_NAME = "Z_LONGEST";

  @TempDir
  private Path scratch;

  @Test
  void payloadGetsTheJvmsOwnBytesWhenTheBridgeIsReadyOnlyNineSecondsAfterItStarts() throws Exception {
    Path root = root("slow-bridge");
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, jvmEnvironment(root), "bytes-slow-bridge", 0,
        String.valueOf(SLOW_BRIDGE.toSeconds()), values(SLOW_BRIDGE_VALUES, VALUE_BYTES));

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
    assertThat(Long.parseLong(reported.getOrDefault("millis", "0")))
        .isBetween(SLOW_BRIDGE.toMillis(), SLOW_BRIDGE_BOUND_MILLIS);
  }

  @Test
  void softFileSizeLimitBelowTheEnvironmentLaunchesAndThePayloadStillHasIt() throws Exception {
    Path root = root("file-size");
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, jvmEnvironment(root),
        PayloadDeliveryProbe.FILE_SIZE_LIMIT, 0, SOFT_FILE_SIZE_BYTES + ":unlimited", values(FILE_SIZE_VALUES, VALUE_BYTES));

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("soft", String.valueOf(SOFT_FILE_SIZE_BYTES / DASH_BLOCK_BYTES))
        .containsEntry("hard", "unlimited");
    assertThat(Long.parseLong(reported.getOrDefault("bytes", "0")))
        .isGreaterThan(SOFT_FILE_SIZE_BYTES);
  }

  @Test
  void hardFileSizeLimitBelowTheEnvironmentRefusesTheLaunchNamingIt() throws Exception {
    Path root = root("hard-file-size");
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, jvmEnvironment(root),
        PayloadDeliveryProbe.FILE_SIZE_LIMIT, 0, SOFT_FILE_SIZE_BYTES + ":" + SOFT_FILE_SIZE_BYTES, values(FILE_SIZE_VALUES, VALUE_BYTES));

    assertThat(reported.get("exit"))
        .startsWith("refused ")
        .contains("the hard file size limit is below the size of the payload's environment");
  }

  @Test
  void launchAndCloseEndWithinTheirBoundWhenTheOuterIsKilledWithinThreeMillisecondsUnderAnEnvironmentOfFiveMegabytes() throws Exception {
    Path root = root("killed-outer");
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, jvmEnvironment(root), PayloadDeliveryProbe.KILLED_OUTER,
        RAISED_STACK_KIB, values(SCALE_VALUES, SCALE_VALUE_BYTES));

    assertThat(reported)
        .containsEntry("exit", "done")
        .containsEntry("wrong", "[]");
    assertThePayloadGotMoreThan(reported, SCALE_VALUES * SCALE_VALUE_BYTES);
    assertThat(Long.parseLong(reported.getOrDefault("longest-millis", String.valueOf(Long.MAX_VALUE))))
        .isLessThanOrEqualTo(KILLED_BOUND_MILLIS);
  }

  @Test
  void interruptAtAnyMomentAfterTheStartOfLaunchWithLargeEnvironmentRefusesNothing() throws Exception {
    Path root = root("interrupted");
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, jvmEnvironment(root), PayloadDeliveryProbe.INTERRUPTED, 0,
        values(INTERRUPT_VALUES, VALUE_BYTES));

    assertThat(reported)
        .containsEntry("exit", "done")
        .containsEntry("refused", "[]")
        .containsEntry("lost-flag", "[]");
    assertThePayloadGotMoreThan(reported, INTERRUPT_VALUES * VALUE_BYTES);
    assertThat(Integer.parseInt(reported.getOrDefault("kept-flag", "0")))
        .isPositive();
  }

  @ParameterizedTest(name = "embedder {0}")
  @ValueSource(strings = {"changed-early", "changed-late", "first-thread-ends", "not-dumpable"})
  void payloadGetsTheEnvironmentTheJdkGivesToEveryChildOfThisEmbedder(String mode) throws Exception {
    Path root = root("embedder-root");
    Map<String, String> reported = Embedder.probe(scratch, root, mode, PayloadDeliveryProbe.VIEW);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
    assertThat(Integer.parseInt(reported.getOrDefault("names", "0")))
        .isPositive();
    assertThat(List.of(reported.get(Embedder.REMOVED), reported.get(Embedder.CHANGED), reported.get(Embedder.ADDED)))
        .isEqualTo(mode.startsWith("changed-") ? List.of("absent", "new", "added") : List.of("old", "old", "absent"));
  }

  @Test
  void namesTheBridgeScriptCountsWithReachThePayloadWithTheCallersValues() throws Exception {
    Path root = root("counters-caller");
    Map<String, String> caller = Map.of("i", "i-" + DECOY, "ready", "ready-" + DECOY);
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, caller);
    Map<String, String> reached = new LinkedHashMap<>();
    caller.keySet()
        .forEach(name -> reached.put(name, observed.variable(name)));
    System.out.println("OBSERVED exit " + observed.exit() + " reached " + reached);

    assertThat(observed.exit())
        .contains(0);
    assertThat(reached)
        .isEqualTo(caller);
  }

  @Test
  void callerNamesNoShellTakesAsVariablesRefuseNoLaunchAndReachNoPayload() throws Exception {
    Path root = root("not-identifiers");
    Map<String, String> caller = Map.of("not-an.identifier", DECOY, "1digit", DECOY, CALLER_MARKER, DECOY);
    Process plain = TestProcesses.startWithoutTheWrapper(List.of("/usr/bin/env", "-0"), root, caller);
    Map<String, byte[]> plainChild = PayloadParityProbe.variables(plain.getInputStream()
        .readAllBytes());
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, caller);
    System.out.println("OBSERVED exit " + observed.exit() + " reached " + caller.keySet()
        .stream()
        .filter(observed.environment()::containsKey)
        .toList());

    assertThat(plainChild)
        .containsKeys("not-an.identifier", "1digit", CALLER_MARKER);
    assertThat(observed.exit())
        .contains(0);
    assertThat(observed.environment())
        .containsKey(CALLER_MARKER)
        .doesNotContainKeys("not-an.identifier", "1digit");
  }

  @Test
  void largestEnvironmentThatLaunchesIsTheLargestOnePlainExecOfTheSessionsArgumentsTakes() throws Exception {
    Path root = root("largest-total");
    List<String> recorded = new ArrayList<>();
    int launches = largest(size -> {
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
          .startingThrough(argv -> {
            recorded.clear();
            recorded.addAll(argv);
            return argv;
          });
      return launches(host, root, filler(size));
    });
    List<String> reference = plainArguments(recorded);
    int execs = largest(size -> execs(reference, root, filler(size)));
    System.out.println("OBSERVED largest filler launched " + launches + " plain exec " + execs + " arguments " + recorded.size());

    assertThat(launches)
        .isEqualTo(execs)
        .isBetween(CHUNK, LARGEST_TOTAL_SEARCHED - 1);
  }

  @Test
  void longestCallerValueTheKernelTakesReachesThePayloadAndOneByteMoreIsRefused() throws Exception {
    Path root = root("longest-value");
    String longest = "x".repeat(KERNEL_STRING_LIMIT - LONGEST_NAME.length() - 2);
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, Map.of(LONGEST_NAME, longest));
    boolean oneByteMore = launches(SeamedCaptureLaunchHost.started(_ -> {}), root, Map.of(LONGEST_NAME, longest + "x"));
    System.out.println("OBSERVED exit " + observed.exit() + " length " + observed.variable(LONGEST_NAME)
        .length() + " one byte more launches " + oneByteMore);

    assertThat(observed.exit())
        .contains(0);
    assertThat(observed.variable(LONGEST_NAME))
        .isEqualTo(longest);
    assertThat(oneByteMore)
        .isFalse();
  }

  private static int largest(IntPredicate fits) {
    int low = 0;
    int high = LARGEST_TOTAL_SEARCHED;
    while (high - low > 1) {
      int middle = (low + high) >>> 1;
      if (fits.test(middle)) {
        low = middle;
      } else {
        high = middle;
      }
    }
    return low;
  }

  private static Map<String, String> filler(int size) {
    Map<String, String> caller = new LinkedHashMap<>();
    int left = size;
    for (int index = 0; left > 0; index++) {
      int length = Math.min(left, CHUNK);
      caller.put("F_%02d".formatted(index), "x".repeat(length));
      left -= length;
    }
    return caller;
  }

  private static boolean launches(BwrapLaunchHost host, Path root, Map<String, String> caller) {
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(PlumbingEnvironmentEnforcementTest.request(root, caller, ":", Optional.empty()))) {
      process.waitFor(Duration.ofSeconds(30));
      assertThat(process.exitCode())
          .contains(0);
      return true;
    } catch (SandboxEstablishmentException refused) {
      assertThat(refused)
          .rootCause()
          .hasMessageContaining(TOO_LARGE);
      return false;
    }
  }

  private static boolean execs(List<String> arguments, Path root, Map<String, String> caller) {
    Map<String, String> environment = new LinkedHashMap<>(caller);
    String proxy = "http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT;
    environment.put("HTTP_PROXY", proxy);
    environment.put("HTTPS_PROXY", proxy);
    try {
      TestProcesses.startWithoutTheWrapper(arguments, root, InheritanceDecoys.LISTED, environment)
          .getInputStream()
          .readAllBytes();
      return true;
    } catch (IOException refused) {
      assertThat(refused)
          .hasMessageContaining(TOO_LARGE);
      return false;
    }
  }

  private List<String> plainArguments(List<String> recorded) throws IOException {
    int firstOption = 0;
    while (!recorded.get(firstOption)
        .startsWith("--")) {
      firstOption++;
    }
    int length = Path.of(recorded.get(0))
        .resolveSibling(BwrapSandboxedProcessLauncher.SESSION_BWRAP_FILE_NAME)
        .toString()
        .getBytes(StandardCharsets.UTF_8).length;
    String program = scratch.toRealPath() + "/" + "p".repeat(length - scratch.toRealPath()
        .toString()
        .length() - 1);
    Files.copy(Path.of("/bin/true")
        .toRealPath(), Path.of(program));
    List<String> arguments = new ArrayList<>(List.of(program));
    arguments.addAll(recorded.subList(firstOption, recorded.size()));
    return arguments;
  }

  private static void assertThePayloadGotMoreThan(Map<String, String> reported, long bytes) {
    assertThat(Long.parseLong(reported.getOrDefault("bytes", "0")))
        .isGreaterThan(bytes);
  }

  private static String values(int count, int bytes) {
    return count + "x" + bytes;
  }

  private static List<byte[]> jvmEnvironment(Path root) {
    return List.of(ExactEnvironment.entry("PATH=/usr/bin:/bin"), ExactEnvironment.entry("HOME=" + root),
        ExactEnvironment.entry("LANG=C.UTF-8"));
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
