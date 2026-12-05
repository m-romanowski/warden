package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

final class PayloadParityProbe {

  static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  static final String REPORT = "R ";
  static final List<String> SHELL_NAMES = List.of("UID", "EUID", "PPID", "SHELLOPTS", "SECONDS", "LINENO", "RANDOM", "SHLVL", "_",
      "OPTIND", "IFS", "PS4");
  static final String NUMERIC_OPTIND = "7";
  static final String DUPLICATED = "DUP";
  static final String NAMED = "WARDEN_ROW_NAMES";

  private static final Duration END_LIMIT = Duration.ofSeconds(240);
  private static final int SHOWN = 20;
  private static final String DIRECTORY_MARKER = "WARDEN_ROW_DIRECTORY=";
  private static final List<String> REPORTING_THE_DIRECTORY = List.of("/bin/sh", "-c",
      "printf '" + DIRECTORY_MARKER + "%s\\0' \"$(/usr/bin/readlink /proc/self/cwd)\"; exec /usr/bin/env -0");
  private static final List<String> REPORTING_THE_ENVIRONMENT = List.of("/usr/bin/env", "-0");
  private static final String STDIN_FILE = "stdin.bin";
  private static final List<String> REPORTING_THE_STDIN = List.of("/bin/sh", "-c",
      "/usr/bin/readlink /proc/self/fd/0 > \"$0.fd\"; /usr/bin/env -0 | /usr/bin/wc -c > \"$0.bytes\"; "
          + "/usr/bin/timeout 2 /bin/cat > \"$0\"; echo \"$?\" > \"$0.exit\"");
  static final String PROXY = "http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT;
  private static final String IDENTIFIER = "[A-Za-z_][A-Za-z0-9_]*";
  private static final String BASE_CHAIN = "exec /bin/sh -c 'exec \"$0\" \"$@\"' /usr/bin/env -0 > \"$0\"";

  private PayloadParityProbe() {
  }

  static void main(String[] arguments) throws Exception {
    String scenario = arguments[0];
    Path root = Path.of(arguments[1]);
    switch (scenario) {
      case "directory" -> reportTheDirectory(launchReportingTheDirectory(root, Map.of(), Path.of(arguments[2])));
      case "directory-unnamed" -> reportTheDirectory(launch(root, Map.of(), Optional.empty(), REPORTING_THE_DIRECTORY));
      case "bytes" -> reportTheBytes(root, jnuCharset(), new KernelBwrapLaunchHost());
      case "bytes-charset-moved" -> {
        Charset atStart = jnuCharset();
        System.setProperty("sun.jnu.encoding", arguments[2]);
        Charset moved = jnuCharset();
        report("moved", moved.name());
        reportTheBytes(root, atStart, new KernelBwrapLaunchHost());
      }
      case PayloadInheritanceProbe.EXACT, PayloadInheritanceProbe.CARRIERS, PayloadInheritanceProbe.HANDED, PayloadInheritanceProbe.PROC ->
          PayloadInheritanceProbe.run(scenario, root, Arrays.asList(arguments)
              .subList(2, arguments.length))
              .forEach(PayloadParityProbe::report);
      case "lookup" -> report("exit", String.valueOf(launchReporting(root, Map.of(), PlantedLookups.command(root))
          .exit()));
      case "bytes-slow-bridge" -> reportTheBytes(root, jnuCharset(), PayloadDeliveryProbe.largeCallerValues(arguments[3]),
          SeamedCaptureLaunchHost.started(_ -> {})
              .startingThrough(PayloadDeliveryProbe.bridgeStartingAfter(TestHostTools.linux()
                  .sleep(), Duration.ofSeconds(Long.parseLong(arguments[2])))));
      case "bytes-near-the-raised-cap" -> reportTheBytes(root, jnuCharset(),
          PayloadEnvironmentScaleEnforcementTest.callerVariablesNearTheRaisedCap(), new KernelBwrapLaunchHost());
      case "names" -> {
        ObservedPayload observed = launchReportingTheEnvironment(root, Map.of());
        report("exit", String.valueOf(observed.exit()));
        report("arrived", String.valueOf(SHELL_NAMES.stream()
            .filter(name -> observed.variable(name)
                .equals(DECOY))
            .toList()));
      }
      default -> PayloadDeliveryProbe.run(scenario, root, Arrays.asList(arguments)
              .subList(2, arguments.length))
          .forEach(PayloadParityProbe::report);
    }
  }

  private static void reportTheDirectory(ObservedPayload observed) {
    report("exit", String.valueOf(observed.exit()));
    report("directory", observed.directory()
        .orElse("absent"));
    report("PWD", observed.variable("PWD"));
    report("PWD-bytes", hash(observed.environment()
        .get("PWD")));
    report("jvm-PWD", String.valueOf(System.getenv("PWD")));
  }

  private static void reportTheBytes(Path root, Charset callerCharset, BwrapLaunchHost host) throws IOException {
    reportTheBytes(root, callerCharset, Map.of("CALLER_TEXT", "caf" + Character.toString(0xE9) + "-" + DECOY), host);
  }

  private static void reportTheBytes(Path root, Charset callerCharset, Map<String, String> caller, BwrapLaunchHost host)
      throws IOException {
    Map<String, byte[]> expected = new TreeMap<>(identifierVariablesOfThisJvm());
    Set<String> inherited = new TreeSet<>(InheritanceDecoys.LISTED);
    inherited.addAll(List.of(named()));
    expected.keySet()
        .retainAll(inherited);
    caller.forEach((name, value) -> expected.put(name, value.getBytes(callerCharset)));
    expected.put("HTTP_PROXY", PROXY.getBytes(StandardCharsets.US_ASCII));
    expected.put("HTTPS_PROXY", PROXY.getBytes(StandardCharsets.US_ASCII));
    expected.put("PWD", root.toString()
        .getBytes(callerCharset));
    long started = System.nanoTime();
    ObservedPayload observed = launch(root, caller, Optional.of(root), REPORTING_THE_ENVIRONMENT, host);
    report("millis", String.valueOf(Duration.ofNanos(System.nanoTime() - started)
        .toMillis()));
    report("exit", String.valueOf(observed.exit()));
    report("charset", callerCharset.name());
    report("names", String.valueOf(observed.environment()
        .size()));
    List<String> differing = differing(expected, observed.environment());
    report("differing", differing.size() <= SHOWN ? String.valueOf(differing) : differing.subList(0, SHOWN) + " and " + (differing.size()
        - SHOWN) + " more");
    for (String name : List.of("X_INVALID", "X_LATIN1", "X_UTF8", "CALLER_TEXT", DUPLICATED)) {
      report(name, hash(observed.environment()
          .get(name)) + " expected " + hash(expected.get(name)));
    }
  }

  static Map<String, String> throughTheBaseChain(Path root, Map<String, String> caller, String run) throws IOException,
      InterruptedException {
    Path output = root.resolveSibling(root.getFileName() + ".base-chain-" + run);
    long started = System.nanoTime();
    Process process = TestProcesses.startWithoutTheWrapper(List.of("/bin/sh", "-c", BASE_CHAIN, output.toString()), root, caller);
    process.getInputStream()
        .readAllBytes();
    boolean ended = process.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    Map<String, String> reported = new TreeMap<>();
    reported.put("reference-" + run + "-millis", String.valueOf(Duration.ofNanos(System.nanoTime() - started)
        .toMillis()));
    reported.put("reference-" + run + "-exit", ended ? String.valueOf(process.exitValue()) : "none");
    reported.put("reference-" + run + "-names", Files.exists(output) ? String.valueOf(entries(Files.readAllBytes(output))
        .size()) : "0");
    return reported;
  }

  static String[] named() {
    return Optional.ofNullable(System.getenv(NAMED))
        .map(names -> names.split(","))
        .orElseGet(() -> new String[0]);
  }

  static ObservedPayload launchReportingTheDirectory(Path root, Map<String, String> caller, Path workingDirectory) throws IOException {
    return launch(root, caller, Optional.of(workingDirectory), REPORTING_THE_DIRECTORY);
  }

  static ObservedPayload launchReportingTheEnvironment(Path root, Map<String, String> caller) throws IOException {
    return launch(root, caller, Optional.of(root), REPORTING_THE_ENVIRONMENT);
  }

  static ObservedPayload launchReportingTheEnvironment(Path root, Map<String, String> caller, List<String> inherited) throws IOException {
    return launch(root, caller, Optional.of(root), REPORTING_THE_ENVIRONMENT, new KernelBwrapLaunchHost(), inherited);
  }

  static ObservedPayload launchReporting(Path root, Map<String, String> caller, List<String> command) throws IOException {
    return launch(root, caller, Optional.of(root), command);
  }

  static Map<String, String> launchReportingTheStdin(Path root, Map<String, String> caller) throws IOException {
    Path stdin = root.resolve(STDIN_FILE);
    List<String> command = new ArrayList<>(REPORTING_THE_STDIN);
    command.add(stdin.toString());
    ObservedPayload observed = launch(root, caller, Optional.of(root), command);
    Map<String, String> reported = new TreeMap<>();
    reported.put("exit", String.valueOf(observed.exit()));
    reported.put("bytes", textOf(stdin.resolveSibling(STDIN_FILE + ".bytes")));
    reported.put("stdin", textOf(stdin.resolveSibling(STDIN_FILE + ".fd"))
        .replaceAll("\\[[0-9]+]", ""));
    reported.put("cat", textOf(stdin.resolveSibling(STDIN_FILE + ".exit")));
    reported.put("read", Files.exists(stdin) ? String.valueOf(Files.size(stdin)) : "absent");
    return reported;
  }

  private static String textOf(Path file) throws IOException {
    return Files.exists(file) ? Files.readString(file)
        .strip() : "absent";
  }

  static List<String> shellNamesDiffering(ObservedPayload observed) {
    Map<String, Predicate<String>> expected = new LinkedHashMap<>();
    for (String name : SHELL_NAMES) {
      expected.put(name, DECOY::equals);
    }
    expected.put("PPID", value -> value.matches("[0-9]+"));
    expected.put("OPTIND", "1"::equals);
    expected.put("IFS", " \t\n"::equals);
    List<String> differing = new ArrayList<>();
    expected.forEach((name, wanted) -> {
      if (!wanted.test(observed.variable(name))) {
        differing.add(name + " got " + hash(observed.environment()
            .get(name)));
      }
    });
    return differing;
  }

  static List<String> differing(Map<String, byte[]> expected, Map<String, byte[]> actual) {
    Set<String> every = new TreeSet<>(expected.keySet());
    every.addAll(actual.keySet());
    List<String> differing = new ArrayList<>();
    for (String name : every) {
      String want = hash(expected.get(name));
      String got = hash(actual.get(name));
      if (!want.equals(got)) {
        differing.add(name + " expected " + want + " got " + got);
      }
    }
    return differing;
  }

  static Map<String, String> reported(String output) {
    Map<String, String> reported = new TreeMap<>();
    output.lines()
        .filter(line -> line.startsWith(REPORT))
        .map(line -> line.substring(REPORT.length()))
        .forEach(line -> {
          int space = line.indexOf(' ');
          reported.put(line.substring(0, space), line.substring(space + 1));
        });
    reported.putIfAbsent("exit", "not reported, the probe printed " + output.lines()
        .filter(line -> !line.startsWith(REPORT))
        .limit(SHOWN)
        .toList());
    return reported;
  }

  static String hash(byte[] value) {
    if (value == null) {
      return "absent";
    }
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256")
              .digest(value))
          .substring(0, 12) + ":" + value.length;
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
  }

  private static ObservedPayload launch(Path root, Map<String, String> caller, Optional<Path> workingDirectory, List<String> command)
      throws IOException {
    return launch(root, caller, workingDirectory, command, new KernelBwrapLaunchHost());
  }

  private static ObservedPayload launch(Path root, Map<String, String> caller, Optional<Path> workingDirectory, List<String> command,
      BwrapLaunchHost host) throws IOException {
    return launch(root, caller, workingDirectory, command, host, List.of(named()));
  }

  private static ObservedPayload launch(Path root, Map<String, String> caller, Optional<Path> workingDirectory, List<String> command,
      BwrapLaunchHost host, List<String> inherited) throws IOException {
    Path log = root.resolveSibling(root.getFileName() + ".log");
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command.toArray(String[]::new))
        .sandboxRoot(root)
        .logFile(log.toFile())
        .environment(caller)
        .inheritEnvironment(inherited.toArray(String[]::new))
        .allowFilesystem(RulePath.tree(root), "parity probe", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE);
    workingDirectory.ifPresent(directory -> builder.workingDirectory(directory.toFile()));
    SandboxLaunchRequest request = builder.build();
    Optional<Integer> exit;
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(request)) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    Map<String, byte[]> environment = new TreeMap<>();
    Optional<String> directory = Optional.empty();
    for (byte[] entry : entries(Files.readAllBytes(log))) {
      String text = new String(entry, StandardCharsets.ISO_8859_1);
      int marker = text.indexOf(DIRECTORY_MARKER);
      if (marker >= 0) {
        directory = Optional.of(new String(Arrays.copyOfRange(entry, marker + DIRECTORY_MARKER.length(), entry.length),
            StandardCharsets.UTF_8));
        continue;
      }
      int equals = text.indexOf('=');
      if (equals > 0) {
        environment.put(text.substring(0, equals), Arrays.copyOfRange(entry, equals + 1, entry.length));
      }
    }
    return new ObservedPayload(exit, environment, directory);
  }

  static Map<String, byte[]> identifierVariablesOfThisJvm() throws IOException {
    Map<String, byte[]> variables = new LinkedHashMap<>();
    for (byte[] entry : entries(Files.readAllBytes(Path.of("/proc/self/environ")))) {
      String text = new String(entry, StandardCharsets.ISO_8859_1);
      int equals = text.indexOf('=');
      if (equals > 0 && text.substring(0, equals)
          .matches(IDENTIFIER)) {
        variables.putIfAbsent(text.substring(0, equals), Arrays.copyOfRange(entry, equals + 1, entry.length));
      }
    }
    return variables;
  }

  static Map<String, byte[]> variables(byte[] block) {
    Map<String, byte[]> variables = new TreeMap<>();
    for (byte[] entry : entries(block)) {
      String text = new String(entry, StandardCharsets.ISO_8859_1);
      int equals = text.indexOf('=');
      if (equals > 0) {
        variables.putIfAbsent(text.substring(0, equals), Arrays.copyOfRange(entry, equals + 1, entry.length));
      }
    }
    return variables;
  }

  private static List<byte[]> entries(byte[] block) {
    List<byte[]> entries = new ArrayList<>();
    int start = 0;
    for (int index = 0; index <= block.length; index++) {
      if (index == block.length || block[index] == 0) {
        if (index > start) {
          entries.add(Arrays.copyOfRange(block, start, index));
        }
        start = index + 1;
      }
    }
    return entries;
  }

  private static Charset jnuCharset() {
    return Charset.forName(System.getProperty("sun.jnu.encoding"));
  }

  private static void report(String key, String value) {
    System.out.println(REPORT + key + " " + value);
  }
}
