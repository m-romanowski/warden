package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PlumbingEnvironmentEnforcementTest {

  static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  static final String PROBE_LIBRARY = "libwardenprobe.so";

  private static final Set<String> OUTER_ENVIRONMENT = Set.of("PATH", "GLIBC_TUNABLES", "HOME", "PWD");
  private static final Set<String> BRIDGE_ENVIRONMENT = Set.of("PATH", "PWD", "GLIBC_TUNABLES", "HOME");
  private static final Set<String> BRIDGE_CHILD_ENVIRONMENT = Set.of("PATH", "PWD", "HOME");
  private static final String PLUMBING_PATH = "/usr/bin:/bin";
  private static final String PLUMBING_TUNABLES = "glibc.rtld.enable_secure=1";
  private static final Set<String> STARTED_BY_THE_EMBEDDING_JVM = Set.of("java", "jspawnhelper", "perl");
  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final Duration SEEN_LIMIT = Duration.ofSeconds(10);
  private static final Duration PROBE_LIMIT = Duration.ofSeconds(120);
  private static final int SANDBOX_CONTROL_PLANE_PORT = 9878;

  @TempDir
  private Path scratch;

  @Test
  void libraryTheCallersLdPreloadNamesLoadsOnlyIntoThePayload() throws Exception {
    Path root = root("preload");
    Path marker = root.resolve("loads");
    Path library = LoaderProbe.library(root.resolve(PROBE_LIBRARY), marker);
    int controls = plainExec(root, "LD_PRELOAD='" + library + "' /bin/true", marker);
    launch(root, Map.of("LD_PRELOAD", library.toString()), "/bin/sleep 0.2");

    assertThat(controls)
        .isPositive();
    assertLoadedOnlyIntoThePayload(marker, controls, 1);
  }

  @Test
  void libraryFoundThroughTheCallersLdLibraryPathLoadsOnlyIntoThePayload() throws Exception {
    Path root = root("library-path");
    Path marker = root.resolve("loads");
    Path directory = Files.createDirectories(root.resolve("lib"));
    LoaderProbe.library(directory.resolve(PROBE_LIBRARY), marker);
    int withoutTheDirectory = plainExec(root, "LD_PRELOAD=" + PROBE_LIBRARY + " /bin/true 2>/dev/null", marker);
    int controls = plainExec(root, "LD_PRELOAD=" + PROBE_LIBRARY + " LD_LIBRARY_PATH='" + directory + "' /bin/true", marker);
    launch(root, Map.of("LD_PRELOAD", PROBE_LIBRARY, "LD_LIBRARY_PATH", directory.toString()), "/bin/sleep 0.2");

    assertThat(withoutTheDirectory)
        .isZero();
    assertThat(controls)
        .isPositive();
    assertLoadedOnlyIntoThePayload(marker, controls, 1);
  }

  @Test
  void libraryFoundThroughAnEmptyElementOfTheCallersLdLibraryPathLoadsOnlyIntoThePayload() throws Exception {
    Path root = root("empty-element");
    Path marker = root.resolve("loads");
    LoaderProbe.library(root.resolve(PROBE_LIBRARY), marker);
    int controls = plainExec(root, "LD_PRELOAD=" + PROBE_LIBRARY + " LD_LIBRARY_PATH=/nonexistent: /bin/true", marker);
    launch(root, Map.of("LD_PRELOAD", PROBE_LIBRARY, "LD_LIBRARY_PATH", "/nonexistent:"), "/bin/sleep 0.2");

    assertThat(controls)
        .isPositive();
    assertLoadedOnlyIntoThePayload(marker, controls, 1);
  }

  @Test
  void gconvModuleOnTheCallersGconvPathLoadsOnlyIntoThePayloadAndIconvRefusesItWithoutDyingOfaSignal() throws Exception {
    Path root = root("gconv");
    Path marker = root.resolve("loads");
    Path exits = root.resolve("iconv-exits");
    Path modules = LoaderProbe.gconvModules(root.resolve("gconv"), marker);
    String convert = "/usr/bin/iconv -f " + LoaderProbe.GCONV_CHARSET + " -t UTF-8 < /dev/null > /dev/null 2>&1; echo $? >> '" + exits
        + "'";
    int controls = plainExec(root, "GCONV_PATH='" + modules + "' " + convert, marker);
    launch(root, Map.of("GCONV_PATH", modules.toString()), convert + "; /bin/sleep 0.2");
    List<String> iconvExits = Files.readAllLines(exits);
    System.out.println("OBSERVED iconv exits outside then inside " + iconvExits);

    assertThat(controls)
        .isPositive();
    assertLoadedOnlyIntoThePayload(marker, controls, 1);
    assertThat(iconvExits)
        .hasSize(2)
        .allSatisfy(exit -> assertThat(Integer.parseInt(exit))
            .isBetween(1, 127));
  }

  @Test
  void libraryTheJvmsOwnLoaderVariablesNameLoadsNowhereInTheSession() throws Exception {
    Path marker = loadsUnderTheJvmsOwnLoaderVariables(root("jvm"));

    assertThat(payloadLoadsOfLibraryNothingElseLoads(marker, 0, STARTED_BY_THE_EMBEDDING_JVM))
        .isZero();
  }

  @Test
  void libraryTheJvmsOwnNamedLoaderVariablesNameLoadsOnlyIntoThePayload() throws Exception {
    Path marker = loadsUnderTheJvmsOwnLoaderVariables(root("jvm-named"), "LD_PRELOAD", "LD_LIBRARY_PATH");

    assertThat(payloadLoadsOfLibraryNothingElseLoads(marker, 0, STARTED_BY_THE_EMBEDDING_JVM))
        .isPositive();
  }

  @Test
  void everyPlumbingProcessHoldsOnlyTheFixedEnvironmentAndTheBridgeScriptNoValue() throws Exception {
    assertThat(System.getenv("PATH"))
        .isNotNull()
        .isNotEqualTo(PLUMBING_PATH);
    Path root = root("scan");
    String home = Files.createDirectories(root.resolve("home"))
        .toString();
    Map<String, String> caller = callerDecoys();
    Map<String, String> given = new LinkedHashMap<>(caller);
    given.put("HOME", home);
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    List<String> wrong = new ArrayList<>();
    Map<String, Set<String>> seen = new TreeMap<>();
    Map<String, Map<String, String>> plumbing = new TreeMap<>();
    Map<String, String> payload = new TreeMap<>();
    String script;
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(request(root, given, "/bin/sleep 5", Optional.of(URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT))))) {
      AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(host.sessionId());
      long sleeper = awaitThePayload(names);
      SandboxedPayloadRows.pause(Duration.ofMillis(500));
      script = Files.readString(BwrapSessionStore.SESSIONS_DIRECTORY.resolve(host.sessionId())
          .resolve("session")
          .resolve(BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME));
      environOf(sleeper)
          .ifPresent(payload::putAll);
      for (long pid : carriers(names)) {
        Optional<Map<String, String>> environment = environOf(pid);
        String exe = exeOf(pid);
        boolean carriesThePayload = labelOf(pid)
            .contains(names.sessionProfile());
        if (environment.isEmpty()) {
          wrong.add("pid " + pid + " " + exe + " environ unreadable");
          continue;
        }
        String key = (carriesThePayload ? "payload " : "plumbing ") + shortExe(exe, host.sessionId());
        seen.merge(key, new TreeSet<>(environment.get()
            .keySet()), (left, right) -> left);
        if (!carriesThePayload) {
          plumbing.put(key + " pid " + pid, environment.get());
        }
      }
      process.destroyForcibly();
    }
    Map<String, String> fixed = Map.of("PATH", PLUMBING_PATH, "GLIBC_TUNABLES", PLUMBING_TUNABLES, "HOME", home, "PWD",
        root.toString());
    plumbing.forEach((process, environment) -> wrong.addAll(unexpectedForPlumbing(process, environment, fixed)));
    System.out.println("OBSERVED environ names " + seen);
    System.out.println("OBSERVED plumbing environ " + plumbing.toString()
        .replace(host.sessionId(), "ID"));

    assertThat(payload)
        .containsEntry("HOME", home);
    assertThat(wrong)
        .isEmpty();
    assertThat(plumbing)
        .anySatisfy((process, _) -> assertThat(process)
            .contains("tools/bwrap pid "))
        .allSatisfy((_, environment) -> assertThat(environment)
            .containsEntry("PATH", PLUMBING_PATH));
    assertThat(plumbing.entrySet())
        .filteredOn(entry -> entry.getKey()
            .contains("tools/bwrap pid "))
        .allSatisfy(entry -> assertThat(entry.getValue())
            .containsEntry("GLIBC_TUNABLES", PLUMBING_TUNABLES));
    assertThat(seen.keySet())
        .anyMatch(key -> key.startsWith("plumbing ") && key.endsWith("tools/bwrap"))
        .anyMatch(key -> key.equals("plumbing " + AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/"
            + BwrapSessionPaths.SOCAT_FILE_NAME))
        .anyMatch(key -> key.startsWith("plumbing ") && key.endsWith("target-shell"));
    assertThat(seen.entrySet())
        .anyMatch(entry -> entry.getKey()
            .startsWith("payload ") && entry.getValue()
            .containsAll(caller.keySet()));
    assertThat(script)
        .doesNotContain(DECOY)
        .doesNotContain(caller.keySet());
  }

  static Map<String, String> callerDecoys() {
    Map<String, String> caller = new LinkedHashMap<>();
    caller.put("CALLER_MARKER", DECOY);
    caller.put("LD_LIBRARY_PATH", "/nonexistent-" + DECOY);
    caller.put("GCONV_PATH", "/nonexistent-" + DECOY);
    caller.put("LOCPATH", "/nonexistent-" + DECOY);
    caller.put("BASH_ENV", "/nonexistent-" + DECOY);
    caller.put("OPENSSL_CONF", "/nonexistent-" + DECOY);
    return caller;
  }

  private static List<String> unexpectedForPlumbing(String process, Map<String, String> environment, Map<String, String> fixed) {
    Set<String> allowed;
    if (process.contains("tools/bwrap pid ")) {
      allowed = OUTER_ENVIRONMENT;
    } else if (process.contains("/target-shell pid ")) {
      allowed = BRIDGE_ENVIRONMENT;
    } else {
      allowed = BRIDGE_CHILD_ENVIRONMENT;
    }
    List<String> unexpected = new ArrayList<>();
    environment.forEach((name, value) -> {
      if (!allowed.contains(name) || !value.equals(fixed.get(name))) {
        unexpected.add("plumbing " + process + " holds " + name + "=" + value);
      }
    });
    if (!environment.containsKey("PATH")) {
      unexpected.add("plumbing " + process + " holds no PATH");
    }
    return unexpected;
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }

  private void launch(Path root, Map<String, String> caller, String payload) throws IOException {
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {},
        SeamedCaptureLaunchHost.started(_ -> {}))
        .launch(request(root, caller, payload, Optional.empty()))) {
      process.waitFor(END_LIMIT);
    }
  }

  static SandboxLaunchRequest request(Path root, Map<String, String> caller, String payload, Optional<URI> controlPlane,
      String... inherited) {
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", payload)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling(root.getFileName() + ".log")
            .toFile())
        .environment(caller)
        .inheritEnvironment(inherited)
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "probe", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
    controlPlane.ifPresent(request::controlPlaneHint);
    return request.build();
  }

  private static int plainExec(Path root, String command, Path marker) throws IOException {
    int before = LoaderProbe.loads(marker)
        .size();
    TestProcesses.run(List.of("/bin/sh", "-c", "cd '" + root + "' && " + command));
    return LoaderProbe.loads(marker)
        .size() - before;
  }

  private static Path loadsUnderTheJvmsOwnLoaderVariables(Path root, String... inherited) throws Exception {
    Path marker = root.resolve("loads");
    Path library = LoaderProbe.library(root.resolve(PROBE_LIBRARY), marker);
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), PlumbingEnvironmentProbe.class
        .getName(), root.toString()));
    command.addAll(List.of(inherited));
    SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command, root, Map.of("LD_PRELOAD", library.toString(),
        "LD_LIBRARY_PATH", "/nonexistent:")), PROBE_LIMIT, command);
    System.out.println("OBSERVED child exit=" + child.exitCode() + " " + child.output()
        .lines()
        .filter(line -> line.startsWith("run "))
        .toList());

    assertThat(child.output())
        .contains("run exit=Optional[0]");
    assertThat(LoaderProbe.loads(marker))
        .anyMatch(load -> load[1].startsWith("unconfined") && load[0].endsWith("/java"));
    return marker;
  }

  static void assertLoadedOnlyIntoThePayload(Path marker, int controls, int payloadLoadsAtLeast) throws IOException {
    assertThat(payloadLoadsOfLibraryNothingElseLoads(marker, controls, Set.of()))
        .isGreaterThanOrEqualTo(payloadLoadsAtLeast);
  }

  private static int payloadLoadsOfLibraryNothingElseLoads(Path marker, int controls, Set<String> outsideTheSandbox) throws IOException {
    List<String[]> loads = LoaderProbe.loads(marker);
    List<String> outsideThePayload = new ArrayList<>();
    int payloadLoads = 0;
    for (String[] load : loads.subList(controls, loads.size())) {
      String label = load[1];
      if (label.equals("unreadable") || label.contains("warden-sandbox-")) {
        payloadLoads++;
      } else if (!label.startsWith("unconfined") || !outsideTheSandbox.contains(String.valueOf(Path.of(load[0])
          .getFileName()))) {
        outsideThePayload.add(String.join("|", load)
            .replaceAll("[0-9a-f]{32}", "ID"));
      }
    }
    System.out.println("OBSERVED controls " + controls + " payload loads " + payloadLoads + " outside the payload " + outsideThePayload);

    assertThat(outsideThePayload)
        .isEmpty();
    return payloadLoads;
  }

  static long awaitThePayload(AppArmorSessionProfileNames names) throws IOException {
    long deadline = System.nanoTime() + SEEN_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      for (long pid : carriers(names)) {
        if (labelOf(pid)
            .contains(names.sessionProfile()) && exeOf(pid)
            .endsWith("/sleep")) {
          return pid;
        }
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
    throw new IllegalStateException("no payload sleep of session " + names.sessionId() + " within " + SEEN_LIMIT);
  }

  private static List<Long> carriers(AppArmorSessionProfileNames names) throws IOException {
    List<Long> carriers = new ArrayList<>();
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        if (name.matches("[0-9]+") && names.carriedBy(labelOf(Long.parseLong(name)))) {
          carriers.add(Long.parseLong(name));
        }
      }
    }
    return carriers;
  }

  private static String labelOf(long pid) {
    try {
      return Files.readString(Path.of("/proc", String.valueOf(pid), "attr", "current"))
          .strip();
    } catch (IOException gone) {
      return "";
    }
  }

  private static String exeOf(long pid) {
    try {
      return Files.readSymbolicLink(Path.of("/proc", String.valueOf(pid), "exe"))
          .toString();
    } catch (IOException gone) {
      return "";
    }
  }

  private static String shortExe(String exe, String sessionId) {
    return exe.replace(sessionId, "ID");
  }

  private static Optional<Map<String, String>> environOf(long pid) {
    byte[] block;
    try {
      block = Files.readAllBytes(Path.of("/proc", String.valueOf(pid), "environ"));
    } catch (IOException unreadable) {
      return Optional.empty();
    }
    Map<String, String> environment = new TreeMap<>();
    String text = new String(block, StandardCharsets.UTF_8);
    for (String entry : text.split("\0")) {
      int equals = entry.indexOf('=');
      if (equals > 0) {
        environment.put(entry.substring(0, equals), entry.substring(equals + 1));
      }
    }
    return Optional.of(environment);
  }
}
