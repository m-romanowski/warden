package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

final class SeatbeltInheritanceProbe {

  static final String EXACT = "exact";
  static final String VALUES = "values";

  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final String WARDENS_PROXY = "http://127\\.0\\.0\\.1:[0-9]+";
  private static final byte[] PROXY = "warden's own proxy".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] SOCKET_DIRECTORY = "warden's own session directory".getBytes(StandardCharsets.US_ASCII);

  private SeatbeltInheritanceProbe() {
  }

  static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[1]);
    Map<String, String> reported = arguments[0].equals(EXACT) ? exact(root) : values(root, Arrays.asList(arguments)
        .subList(2, arguments.length));
    reported.forEach((key, value) -> System.out.println(PayloadParityProbe.REPORT + key + " " + value));
  }

  private static Map<String, String> exact(Path root) throws Exception {
    Map<String, byte[]> expected = new TreeMap<>();
    System.getenv()
        .forEach((name, value) -> {
          if (InheritanceDecoys.LISTED.contains(name)) {
            expected.put(name, value.getBytes(StandardCharsets.US_ASCII));
          }
        });
    InheritanceDecoys.callers()
        .forEach((name, value) -> expected.put(name, value.getBytes(StandardCharsets.US_ASCII)));
    InheritanceDecoys.macOsProxySet("")
        .forEach((name, value) -> expected.put(name, value.isEmpty() ? PROXY : value.getBytes(StandardCharsets.US_ASCII)));
    expected.put(SessionSocketDirectory.ENVIRONMENT_NAME, SOCKET_DIRECTORY);
    ObservedPayload observed = launch(root, InheritanceDecoys.callers());
    Map<String, byte[]> got = new TreeMap<>(observed.environment());
    if (observed.variable(SessionSocketDirectory.ENVIRONMENT_NAME)
        .matches("/.*/" + LauncherSessionDirectory.NAME + "/ws-[0-9a-z]{13}")) {
      got.put(SessionSocketDirectory.ENVIRONMENT_NAME, SOCKET_DIRECTORY);
    }
    for (String name : InheritanceDecoys.PROXY_NAMES) {
      if (observed.variable(name)
          .matches(WARDENS_PROXY)) {
        got.put(name, PROXY);
      }
    }
    Process child = TestProcesses.startWithoutTheWrapper(List.of("/usr/bin/env", "-0"), root, Map.of());
    byte[] block = child.getInputStream()
        .readAllBytes();
    child.waitFor();
    Map<String, String> reported = new TreeMap<>();
    reported.put("jvm-lacks", String.valueOf(InheritanceDecoys.unlistedMissingFrom(System.getenv()
        .keySet())));
    reported.put("child-lacks", String.valueOf(InheritanceDecoys.unlistedMissingFrom(PayloadParityProbe.variables(block)
        .keySet())));
    reported.put("exit", String.valueOf(observed.exit()));
    reported.put("differing", String.valueOf(PayloadParityProbe.differing(expected, got)));
    return reported;
  }

  private static Map<String, String> values(Path root, List<String> names) throws IOException {
    ObservedPayload observed = launch(root, Map.of());
    Map<String, String> reported = new TreeMap<>();
    reported.put("exit", String.valueOf(observed.exit()));
    names.forEach(name -> reported.put(name, PayloadParityProbe.hash(observed.environment()
        .get(name))));
    return reported;
  }

  private static ObservedPayload launch(Path root, Map<String, String> caller) throws IOException {
    Path log = root.resolveSibling(root.getFileName() + ".log");
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/usr/bin/env", "-0")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(log.toFile())
        .environment(caller)
        .inheritEnvironment(PayloadParityProbe.named());
    ServiceRoutes.workspaceRules(root)
        .forEach(builder::filesystemRule);
    Optional<Integer> exit;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(builder.build())) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    return new ObservedPayload(exit, PayloadParityProbe.variables(Files.readAllBytes(log)), Optional.empty());
  }
}
