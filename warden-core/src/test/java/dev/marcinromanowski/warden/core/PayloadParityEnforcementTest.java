package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadParityEnforcementTest {

  private static final String DECOY = PayloadParityProbe.DECOY;
  private static final long CHILD_LIMIT_SECONDS = 180;
  private static final int QUOTE_VALUES = 12;
  private static final int QUOTES_PER_VALUE = 120 * 1024;
  private static final String INVALID_UTF8 = "\\377\\376";
  private static final String LATIN1 = "caf\\351-";
  private static final String UTF8 = "caf\\303\\251-";
  private static final List<String> RAW_NAMES = List.of("X_INVALID", "X_LATIN1", "X_UTF8");
  private static final int KERNEL_STRING_LIMIT = 128 * 1024;
  private static final int LARGE_VALUES = 15;
  private static final int LARGE_VALUE_BYTES = 125_000;
  private static final int HEADER_VALUES = 4;
  private static final int HEADER_VALUE_BYTES = 100_000;
  private static final byte LATIN1_E_ACUTE = (byte) 0xE9;
  private static final String TIMED_OUT = "124";
  private static final Map<String, String> SECURE_MODE_STRIPS = Map.of("TMPDIR", "/tmp/" + DECOY, "MALLOC_ARENA_MAX", "2", "TZDIR",
      "/nonexistent-" + DECOY);

  @TempDir
  private Path scratch;

  @TempDir(factory = UnderTheHome.class)
  private Path home;

  @Test
  void payloadStartsInTheHomeTheJvmNamesWhenTheWorkingDirectoryIsNotInTheSandbox() throws Exception {
    Path root = root("directory-jvm");
    Path outside = Files.createDirectories(scratch.resolve("outside"));
    Map<String, String> jvm = childEnvironment(root, "LANG", "C.UTF-8");
    jvm.put("HOME", root.toString());
    Map<String, String> reported = child(jvm, List.of(), "directory", root, outside.toString());

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("directory", root.toString())
        .containsEntry("PWD", root.toString());
  }

  @Test
  void payloadStartsInTheHomeTheCallerNamesWhenTheWorkingDirectoryIsNotInTheSandbox() throws Exception {
    Path root = root("directory-caller");
    Path outside = Files.createDirectories(scratch.resolve("outside"));
    ObservedPayload observed = PayloadParityProbe.launchReportingTheDirectory(root, Map.of("HOME", root.toString()),
        outside);
    System.out.println("OBSERVED exit " + observed.exit() + " directory is root " + observed.directory()
        .map(root.toString()::equals) + " PWD " + PayloadParityProbe.hash(observed.environment()
        .get("PWD")) + " root " + PayloadParityProbe.hash(root.toString()
        .getBytes(StandardCharsets.UTF_8)));

    assertThat(observed.exit())
        .contains(0);
    assertThat(observed.directory())
        .contains(root.toString());
    assertThat(observed.variable("PWD"))
        .isEqualTo(root.toString());
  }

  @Test
  void payloadGetsTheJvmsOwnBytesWhenTheJvmRunsInUtf8() throws Exception {
    Path root = root("bytes-utf8");
    Map<String, String> reported = child(naming(childEnvironment(root, "LANG", "C.UTF-8"), RAW_NAMES), rawValues(), "bytes", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("charset", "UTF-8")
        .containsEntry("differing", "[]");
  }

  @Test
  void payloadGetsTheJvmsOwnBytesWhenTheJvmRunsInThePosixLocale() throws Exception {
    Path root = root("bytes-c");
    Map<String, String> reported = child(naming(childEnvironment(root, "LC_ALL", "C"), RAW_NAMES), rawValues(), "bytes", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .doesNotContainEntry("charset", "UTF-8")
        .containsEntry("differing", "[]");
  }

  @Test
  void callerMapOfSingleQuotesTheKernelTakesAtTheBaseLaunchesWithEveryValueIntact() throws Exception {
    Path root = root("quotes");
    Map<String, String> caller = new LinkedHashMap<>();
    for (int value = 0; value < QUOTE_VALUES; value++) {
      caller.put("QUOTES_" + value, DECOY + "'".repeat(QUOTES_PER_VALUE));
    }
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, caller);
    List<String> differing = new ArrayList<>();
    caller.forEach((name, value) -> {
      String want = PayloadParityProbe.hash(value.getBytes(StandardCharsets.UTF_8));
      String got = PayloadParityProbe.hash(observed.environment()
          .get(name));
      if (!want.equals(got)) {
        differing.add(name + " expected " + want + " got " + got);
      }
    });
    System.out.println("OBSERVED exit " + observed.exit() + " caller bytes " + caller.values()
        .stream()
        .mapToInt(String::length)
        .sum() + " differing " + differing);

    assertThat(observed.exit())
        .contains(0);
    assertThat(differing)
        .isEmpty();
  }

  @Test
  void namesThatMeanSomethingToTheShellReachNoPayloadFromTheJvmAndEndNoLaunch() throws Exception {
    Path root = root("names-jvm");
    Map<String, String> jvm = childEnvironment(root, "LANG", "C.UTF-8");
    for (String name : PayloadParityProbe.SHELL_NAMES) {
      jvm.put(name, DECOY);
    }
    Map<String, String> reported = child(jvm, List.of(), "names", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("arrived", "[]");
  }

  @Test
  void namesThatMeanSomethingToTheShellReachThePayloadFromTheCallerAsTheShellLeavesThem() throws Exception {
    Path root = root("names-caller");
    Map<String, String> caller = new LinkedHashMap<>();
    for (String name : PayloadParityProbe.SHELL_NAMES) {
      caller.put(name, DECOY);
    }
    caller.put("OPTIND", PayloadParityProbe.NUMERIC_OPTIND);
    ObservedPayload numeric = PayloadParityProbe.launchReportingTheEnvironment(root, caller);
    caller.put("OPTIND", DECOY);
    ObservedPayload notNumeric = PayloadParityProbe.launchReportingTheEnvironment(root("names-caller-optind"), caller);
    List<String> differing = PayloadParityProbe.shellNamesDiffering(numeric);
    System.out.println("OBSERVED exit " + numeric.exit() + " differing " + differing + " not numeric OPTIND exit " + notNumeric.exit());

    assertThat(numeric.exit())
        .contains(0);
    assertThat(differing)
        .isEmpty();
    assertThat(notNumeric.exit())
        .contains(2);
  }

  @Test
  void jvmValueAsLongAsTheKernelTakesOneStringReachesThePayloadInThePosixLocale() throws Exception {
    Path root = root("size-string");
    Path value = bytes(root.resolveSibling("size-string.value"), KERNEL_STRING_LIMIT - "Z_BIG=".length() - 1, LATIN1_E_ACUTE);
    Map<String, String> reported = child(naming(childEnvironment(root, "LC_ALL", "C"), List.of("Z_BIG")),
        List.of(fromFile("Z_BIG", value)), "bytes", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
  }

  @Test
  void jvmEnvironmentAsLargeAsTheKernelTakesReachesThePayloadInThePosixLocale() throws Exception {
    Path root = root("size-total");
    Path value = bytes(root.resolveSibling("size-total.value"), LARGE_VALUE_BYTES, LATIN1_E_ACUTE);
    List<String> raw = new ArrayList<>();
    List<String> names = new ArrayList<>();
    for (int index = 0; index < LARGE_VALUES; index++) {
      names.add("Z_TOTAL_" + index);
      raw.add(fromFile("Z_TOTAL_" + index, value));
    }
    Map<String, String> reported = child(naming(childEnvironment(root, "LC_ALL", "C"), names), raw, "bytes", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
  }

  @ParameterizedTest(name = "single-line JVM values with backslashes between {0} values")
  @ValueSource(strings = {"single-line", "multi-line"})
  void singleLineJvmValuesWithBackslashesReachThePayloadWithTheJvmsOwnBytes(String neighbours) throws Exception {
    Path root = root("backslashes");
    Map<String, String> jvm = childEnvironment(root, "LANG", "C.UTF-8");
    boolean multiLine = neighbours.equals("multi-line");
    int index = 0;
    for (Map.Entry<String, String> value : BackslashValues.singleLine()
        .entrySet()) {
      if (multiLine) {
        jvm.put("MULTI_" + index, BackslashValues.multiLine(index));
        index++;
      }
      jvm.put(value.getKey(), value.getValue());
    }
    if (multiLine) {
      jvm.put("MULTI_" + index, BackslashValues.multiLine(index));
    }
    List<String> names = jvm.keySet()
        .stream()
        .filter(name -> name.startsWith("MULTI_") || name.startsWith("BACKSLASH_"))
        .toList();
    Map<String, String> reported = child(naming(jvm, names), List.of(), "bytes", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
  }

  @Test
  void jvmVariableNamedTwiceReachesThePayloadWithTheValueItWasFirstGiven() throws Exception {
    Path root = root("duplicated");
    String first = "first-" + DECOY;
    List<byte[]> environment = new ArrayList<>();
    for (String entry : List.of("PATH=/usr/bin:/bin", "HOME=" + root, "PWD=" + root, "LANG=C.UTF-8", "JVM_MARKER=" + DECOY,
        PayloadParityProbe.DUPLICATED + "=" + first, PayloadParityProbe.DUPLICATED + "=second-" + DECOY, "PWD=/dup-pwd",
        "HOME=/dup-home", "PATH=/dup-path", "GLIBC_TUNABLES=glibc.malloc.check=3", "GLIBC_TUNABLES=dup", PayloadParityProbe.NAMED
            + "=" + PayloadParityProbe.DUPLICATED)) {
      environment.add(ExactEnvironment.entry(entry));
    }
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, environment, "bytes");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]")
        .containsEntry(PayloadParityProbe.DUPLICATED, PayloadParityProbe.hash(first.getBytes(StandardCharsets.US_ASCII)) + " expected "
            + PayloadParityProbe.hash(first.getBytes(StandardCharsets.US_ASCII)));
  }

  @ParameterizedTest(name = "JVM PWD naming link to the working directory under {0}")
  @ValueSource(strings = {"tmp", "home"})
  void jvmsPwdReachesNeitherBwrapNorThePayload(String location) throws Exception {
    Path root = spelledRoot(location, "jvm");
    String pwd = root + "/link";
    Map<String, String> jvm = childEnvironment(root, "LANG", "C.UTF-8");
    jvm.put("PWD", pwd);
    Map<String, String> reported = child(jvm, List.of(), List.of(), root, "directory", root, root.toString());

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("jvm-PWD", pwd)
        .containsEntry("directory", root.toString())
        .containsEntry("PWD", root.toString());
  }

  @ParameterizedTest(name = "caller PWD {1} under {0}")
  @MethodSource("spellings")
  void payloadGetsTheDirectoryAndPwdBwrapPicksForTheCallersSpellingOfTheWorkingDirectory(String location, String spelling)
      throws Exception {
    Path root = spelledRoot(location, "caller");
    String pwd = root + spelling;
    ObservedPayload observed = PayloadParityProbe.launchReportingTheDirectory(root, Map.of("PWD", pwd), root);
    System.out.println("OBSERVED " + location + " " + spelling + " exit " + observed.exit() + " directory " + observed.directory()
        + " PWD " + observed.variable("PWD"));

    assertThat(observed.exit())
        .contains(0);
    assertThat(observed.directory())
        .contains(root.toString());
    assertThat(observed.variable("PWD"))
        .isEqualTo(pwdBwrapKeeps(root, pwd));
  }

  @Test
  void payloadGetsTheJvmsOwnBytesWhenTheEmbedderMovesTheCharsetPropertyAtRunTime() throws Exception {
    Path root = root("bytes-moved");
    Map<String, String> reported = child(naming(childEnvironment(root, "LANG", "C.UTF-8"), RAW_NAMES), rawValues(), List.of(), root,
        "bytes-charset-moved", root, "ISO-8859-1");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("moved", "ISO-8859-1")
        .containsEntry("charset", "UTF-8")
        .containsEntry("differing", "[]");
  }

  @Test
  void payloadStartsInTheHomeWhenTheRequestNamesNoDirectoryAndTheJvmRunsOutsideTheSandboxWithUserDirAtTheRoot() throws Exception {
    Path root = root("unnamed");
    Path outside = Files.createDirectories(scratch.resolve("unnamed-outside"))
        .toRealPath();
    Map<String, String> jvm = childEnvironment(root, "LANG", "C.UTF-8");
    jvm.put("HOME", root.toString());
    jvm.put("PWD", outside.toString());
    Map<String, String> reported = child(jvm, List.of(), List.of("-Duser.dir=/"), outside, "directory-unnamed", root);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("directory", root.toString())
        .containsEntry("PWD", root.toString());
  }

  @Test
  void namesSecureModeWouldStripReachThePayloadFromTheJvmWithTheJvmsOwnBytes() throws Exception {
    Path root = root("secure-names-jvm");
    List<byte[]> environment = new ArrayList<>(List.of(ExactEnvironment.entry("PATH=/usr/bin:/bin"), ExactEnvironment.entry("HOME="
        + root), ExactEnvironment.entry("LANG=C.UTF-8")));
    SECURE_MODE_STRIPS.forEach((name, value) -> environment.add(ExactEnvironment.entry(name + "=" + value)));
    environment.add(ExactEnvironment.entry(PayloadParityProbe.NAMED + "=" + String.join(",", SECURE_MODE_STRIPS.keySet())));
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, environment, "bytes");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", "[]");
  }

  @Test
  void namesSecureModeWouldStripReachThePayloadFromTheCaller() throws Exception {
    Path root = root("secure-names-caller");
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, SECURE_MODE_STRIPS);
    Map<String, String> reached = new LinkedHashMap<>();
    SECURE_MODE_STRIPS.keySet()
        .forEach(name -> reached.put(name, observed.variable(name)));
    System.out.println("OBSERVED exit " + observed.exit() + " reached " + reached.keySet()
        .stream()
        .filter(name -> reached.get(name)
            .equals(SECURE_MODE_STRIPS.get(name)))
        .toList());

    assertThat(observed.exit())
        .contains(0);
    assertThat(reached)
        .isEqualTo(SECURE_MODE_STRIPS);
  }

  @Test
  void payloadsStdinIsAnOpenPipeThatHoldsNothing() throws Exception {
    Map<String, String> reported = PayloadParityProbe.launchReportingTheStdin(root("stdin"), Map.of());
    System.out.println("OBSERVED stdin " + reported);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("stdin", "pipe:")
        .containsEntry("cat", TIMED_OUT)
        .containsEntry("read", "0");
  }

  @Test
  void payloadsStdinIsAnOpenPipeThatHoldsNothingWhenTheCallersEnvironmentIsLargerThanOnePipeHolds() throws Exception {
    Map<String, String> reported = PayloadParityProbe.launchReportingTheStdin(root("stdin-large"),
        PayloadDeliveryProbe.largeCallerValues(HEADER_VALUES + "x" + HEADER_VALUE_BYTES));
    System.out.println("OBSERVED stdin " + reported);
    assertThat(Long.parseLong(reported.get("bytes")))
        .isGreaterThan(HEADER_VALUES * HEADER_VALUE_BYTES);

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("stdin", "pipe:")
        .containsEntry("cat", TIMED_OUT)
        .containsEntry("read", "0");
  }

  static Stream<Arguments> spellings() {
    List<Arguments> spellings = new ArrayList<>();
    for (String location : List.of("tmp", "home")) {
      for (String spelling : List.of("/link", "/", "/./", "/sub/../link")) {
        spellings.add(Arguments.of(location, spelling));
      }
    }
    return spellings.stream();
  }

  private static String pwdBwrapKeeps(Path root, String pwd) {
    return root.startsWith(Path.of("/tmp")) ? root.toString() : pwd;
  }

  private Path spelledRoot(String location, String name) throws IOException {
    Path parent = location.equals("home") ? home : scratch;
    Path root = Files.createDirectories(parent.resolve(name))
        .toRealPath();
    Files.createDirectories(root.resolve("sub"));
    Files.createSymbolicLink(root.resolve("link"), root);
    return root;
  }

  private static Path bytes(Path file, int length, byte value) throws IOException {
    byte[] content = new byte[length];
    Arrays.fill(content, value);
    return Files.write(file, content);
  }

  private static String fromFile(String name, Path file) {
    return "export " + name + "=\"$(/bin/cat '" + file + "')\"";
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }

  private static Map<String, String> childEnvironment(Path root, String localeName, String locale) {
    Map<String, String> environment = new LinkedHashMap<>();
    environment.put("PATH", "/usr/bin:/bin");
    environment.put("HOME", root.resolve("home")
        .toString());
    environment.put(localeName, locale);
    environment.put("JVM_MARKER", DECOY);
    return environment;
  }

  private static Map<String, String> naming(Map<String, String> jvm, List<String> names) {
    jvm.put(PayloadParityProbe.NAMED, String.join(",", names));
    return jvm;
  }

  private static List<String> rawValues() {
    return List.of("export X_INVALID=\"$(printf '" + INVALID_UTF8 + DECOY + "')\"", "export X_LATIN1=\"$(printf '" + LATIN1 + DECOY
        + "')\"", "export X_UTF8=\"$(printf '" + UTF8 + DECOY + "')\"");
  }

  private static Map<String, String> child(Map<String, String> jvm, List<String> rawValues, String scenario, Path root, String... more)
      throws Exception {
    return child(jvm, rawValues, List.of(), root, scenario, root, more);
  }

  private static Map<String, String> child(Map<String, String> jvm, List<String> rawValues, List<String> jvmArguments, Path directory,
      String scenario, Path root, String... more) throws Exception {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i"));
    jvm.forEach((name, value) -> command.add(name + "=" + value));
    if (!rawValues.isEmpty()) {
      command.addAll(List.of("/bin/sh", "-c", String.join("\n", rawValues) + "\nexec \"$@\"", "sh"));
    }
    command.add(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString());
    command.addAll(jvmArguments);
    command.addAll(List.of("--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), PayloadParityProbe.class
        .getName(), scenario, root.toString()));
    command.addAll(List.of(more));
    Process process = TestProcesses.start(command, directory, Map.of());
    String output = new String(process.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    boolean ended = process.waitFor(CHILD_LIMIT_SECONDS, TimeUnit.SECONDS);
    Map<String, String> reported = PayloadParityProbe.reported(output);
    System.out.println("OBSERVED " + scenario + " child ended " + ended + " " + reported);
    return reported;
  }
}
