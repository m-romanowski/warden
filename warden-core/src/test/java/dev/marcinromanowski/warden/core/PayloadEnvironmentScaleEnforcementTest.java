package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadEnvironmentScaleEnforcementTest {

  private static final String DECOY = PayloadParityProbe.DECOY;
  private static final int NEWLINE_VALUES = 15;
  private static final int NEWLINES_PER_VALUE = 125_000;
  private static final int CALLER_VARIABLES = 30_000;
  private static final long RAISED_STACK_KIB = 64 * 1024;
  private static final int SMALLEST_CALLER_VARIABLES_AT_THE_RAISED_CAP = 418_000;
  private static final int NEWLINES_OF_THE_LAST_VALUE = 131_060;
  private static final double TIMES_THE_BASE_CHAIN_AND_THE_SETUP = 5;
  private static final String FIRST = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_";
  private static final String REST = FIRST + "0123456789";
  private static final Set<String> COUNTERS_OF_THE_BASES_SCRIPT = Set.of("i", "ready");

  @TempDir
  private Path scratch;

  @Test
  void fifteenCallerValuesOfOneHundredTwentyFiveThousandNewlinesEachReachThePayload() throws Exception {
    Path root = root("caller-newlines");
    Map<String, String> caller = new LinkedHashMap<>();
    for (int index = 0; index < NEWLINE_VALUES; index++) {
      caller.put("N_NL%02d".formatted(index), "x" + "\n".repeat(NEWLINES_PER_VALUE));
    }
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, caller);
    List<String> differing = caller.keySet()
        .stream()
        .filter(name -> !caller.get(name)
            .equals(observed.variable(name)))
        .toList();
    System.out.println("OBSERVED exit " + observed.exit() + " differing " + differing);

    assertThat(observed.exit())
        .contains(0);
    assertThat(differing)
        .isEmpty();
  }

  @Test
  void callerEnvironmentNearTheCapOfRaisedStackLimitReachesThePayload() throws Exception {
    Path root = root("caller-raised-cap");
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, jvmEnvironment(root), "bytes-near-the-raised-cap",
        RAISED_STACK_KIB);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
    assertThat(Integer.parseInt(reported.getOrDefault("names", "0")))
        .isGreaterThan(SMALLEST_CALLER_VARIABLES_AT_THE_RAISED_CAP);
  }

  @Test
  void thirtyThousandCallerVariablesReachThePayloadWithinTheTimeTheBaseTakesWithRoomToSpare() throws Exception {
    Path root = root("caller-variables");
    Map<String, String> caller = new LinkedHashMap<>();
    for (int index = 0; index < CALLER_VARIABLES; index++) {
      caller.put("C%06d".formatted(index), "v%06d".formatted(index));
    }
    final long setupBefore = millisOfLaunchWithoutCallerVariables(root("no-caller-variables-before"));
    Map<String, String> reported = new TreeMap<>(PayloadParityProbe.throughTheBaseChain(root, caller, "before"));
    long started = System.nanoTime();
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, caller);
    reported.put("millis", String.valueOf(Duration.ofNanos(System.nanoTime() - started)
        .toMillis()));
    reported.putAll(PayloadParityProbe.throughTheBaseChain(root, caller, "after"));
    final long setup = Math.min(setupBefore, millisOfLaunchWithoutCallerVariables(root("no-caller-variables-after")));
    List<String> differing = new ArrayList<>();
    caller.forEach((name, value) -> {
      if (!value.equals(observed.variable(name))) {
        differing.add(name + " got " + PayloadParityProbe.hash(observed.environment()
            .get(name)));
      }
    });
    System.out.println("OBSERVED exit " + observed.exit() + " names " + observed.environment()
        .size() + " differing " + differing.size() + " " + differing.subList(0, Math.min(5, differing.size())));

    assertThat(observed.exit())
        .contains(0);
    assertThat(differing)
        .isEmpty();
    assertInTheTimeOfTheBaseChain("caller", CALLER_VARIABLES, reported, setup, TIMES_THE_BASE_CHAIN_AND_THE_SETUP);
  }

  private static long millisOfLaunchWithoutCallerVariables(Path root) throws IOException {
    long started = System.nanoTime();
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, Map.of());

    assertThat(observed.exit())
        .contains(0);
    return Duration.ofNanos(System.nanoTime() - started)
        .toMillis();
  }

  private static void assertInTheTimeOfTheBaseChain(String name, int values, Map<String, String> reported, long setup, double times) {
    long baseChain = Math.min(millisOf(reported, "reference-before-millis", 0), millisOf(reported, "reference-after-millis", 0));
    long reference = setup + baseChain;
    long took = millisOf(reported, "millis", Long.MAX_VALUE);
    System.out.println("OBSERVED " + name + " took " + took + " ms reference " + reference + " ms setup " + setup + " before "
        + reported.get("reference-before-millis") + " after " + reported.get("reference-after-millis") + " ratio "
        + String.format(Locale.ROOT, "%.3f", (double) took / reference));

    assertThat(reported)
        .containsEntry("reference-before-exit", "0")
        .containsEntry("reference-after-exit", "0");
    for (String run : List.of("before", "after")) {
      assertThat(Integer.parseInt(reported.getOrDefault("reference-" + run + "-names", "0")))
          .isGreaterThan(values);
    }
    assertThat(took)
        .isLessThanOrEqualTo((long) (times * reference));
  }

  private static long millisOf(Map<String, String> reported, String key, long absent) {
    return Long.parseLong(reported.getOrDefault(key, String.valueOf(absent)));
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }

  private static List<String> smallestNames(int count) {
    List<String> names = new ArrayList<>();
    for (int length = 1; names.size() < count; length++) {
      long total = FIRST.length() * (long) Math.pow(REST.length(), length - 1);
      for (long index = 0; index < total && names.size() < count; index++) {
        StringBuilder name = new StringBuilder();
        long rest = index;
        for (int at = 1; at < length; at++) {
          name.insert(0, REST.charAt((int) (rest % REST.length())));
          rest /= REST.length();
        }
        name.insert(0, FIRST.charAt((int) rest));
        String text = name.toString();
        if (!text.equals(text.toUpperCase(Locale.ROOT)) && !COUNTERS_OF_THE_BASES_SCRIPT.contains(text)) {
          names.add(text);
        }
      }
    }
    return names;
  }

  static Map<String, String> callerVariablesNearTheRaisedCap() {
    Map<String, String> caller = new LinkedHashMap<>();
    smallestNames(SMALLEST_CALLER_VARIABLES_AT_THE_RAISED_CAP)
        .forEach(name -> caller.put(name, "x"));
    caller.put("N_NL", "x" + "\n".repeat(NEWLINES_OF_THE_LAST_VALUE));
    return caller;
  }

  private static List<byte[]> jvmEnvironment(Path root) {
    List<byte[]> environment = new ArrayList<>();
    environment.add(ExactEnvironment.entry("PATH=/usr/bin:/bin"));
    environment.add(ExactEnvironment.entry("HOME=" + root));
    environment.add(ExactEnvironment.entry("LANG=C.UTF-8"));
    environment.add(ExactEnvironment.entry("JVM_MARKER=" + DECOY));
    return environment;
  }
}
