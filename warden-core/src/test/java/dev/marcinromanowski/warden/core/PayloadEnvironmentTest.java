package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import java.io.File;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class PayloadEnvironmentTest {

  private static final Path SOCKET_DIRECTORY = Path.of("/private/tmp/warden-session");

  private static final String PROXY = "http://127.0.0.1:1080";
  private static final String NAMED = "ROW_NAMED";
  private static final String TWIN = "ROW_NAMED_TWIN";

  @Test
  void keepsTheListedVariablesAloneWithTheValuesTheBuilderHolds() {
    Map<String, String> listed = InheritanceDecoys.listed(Path.of("/nonexistent-home"));
    Map<String, String> held = new LinkedHashMap<>(listed);
    held.putAll(InheritanceDecoys.unlisted());

    Map<String, String> expected = new HashMap<>(listed);
    expected.putAll(InheritanceDecoys.linuxProxySet(PROXY));
    assertThat(environmentOf(held, builder()))
        .isEqualTo(expected);
  }

  @Test
  void keepsNamedVariableBesideTheListedOnesAndNotItsTwin() {
    Map<String, String> held = Map.of("PATH", "/usr/bin", NAMED, InheritanceDecoys.JVM_VALUE, TWIN, InheritanceDecoys.JVM_VALUE);

    Map<String, String> expected = new HashMap<>(InheritanceDecoys.linuxProxySet(PROXY));
    expected.put("PATH", "/usr/bin");
    expected.put(NAMED, InheritanceDecoys.JVM_VALUE);
    assertThat(environmentOf(held, builder()
        .inheritEnvironment(NAMED)))
        .isEqualTo(expected);
  }

  @Test
  void emptyValueStaysEmptyAndVariableNobodyHoldsStaysAbsent() {
    Map<String, String> environment = environmentOf(Map.of("COLORTERM", "", NAMED, ""), builder()
        .inheritEnvironment(NAMED, TWIN));

    assertThat(environment)
        .containsEntry("COLORTERM", "")
        .containsEntry(NAMED, "")
        .doesNotContainKeys("TERM", TWIN);
  }

  @Test
  void callersValueWinsOverTheInheritedOneAndItsOtherNamesStay() {
    Map<String, String> held = Map.of("TERM", InheritanceDecoys.LISTED_VALUE, NAMED, InheritanceDecoys.JVM_VALUE);
    Map<String, String> environment = environmentOf(held, builder()
        .inheritEnvironment(NAMED)
        .environment("TERM", InheritanceDecoys.CALLER_VALUE)
        .environment(NAMED, InheritanceDecoys.CALLER_VALUE)
        .environment(InheritanceDecoys.CALLER_MARKER, InheritanceDecoys.CALLER_VALUE));

    assertThat(environment)
        .containsEntry("TERM", InheritanceDecoys.CALLER_VALUE)
        .containsEntry(NAMED, InheritanceDecoys.CALLER_VALUE)
        .containsEntry(InheritanceDecoys.CALLER_MARKER, InheritanceDecoys.CALLER_VALUE);
  }

  @Test
  void jvmsProxyVariablesNeverReachThePayloadWhileWardensSetDoes() {
    Map<String, String> held = Map.of("HTTP_PROXY", InheritanceDecoys.JVM_VALUE, "https_proxy", InheritanceDecoys.JVM_VALUE,
        "No_Proxy", InheritanceDecoys.JVM_VALUE);
    Map<String, String> environment = environmentOf(held, builder());

    assertThat(environment)
        .containsEntry("HTTP_PROXY", PROXY)
        .containsEntry("https_proxy", PROXY)
        .doesNotContainKey("No_Proxy");
  }

  @ParameterizedTest
  @MethodSource("launchers")
  void launcherGivesWhatItStartsTheListedVariablesOfThisJvmThenTheCallersThenItsProxySet(
      Function<SandboxLaunchRequest, ProcessBuilder> launcher,
      Map<String, String> proxySet
  ) {
    Map<String, String> caller = InheritanceDecoys.callers();
    Map<String, String> expected = new HashMap<>(System.getenv());
    expected.keySet()
        .retainAll(InheritanceDecoys.LISTED);
    expected.putAll(caller);
    expected.putAll(proxySet);
    Set<String> unlisted = new TreeSet<>(System.getenv()
        .keySet());
    unlisted.removeAll(expected.keySet());

    Map<String, String> given = launcher.apply(builder()
        .environment(caller)
        .build())
        .environment();

    assertThat(unlisted)
        .isNotEmpty();
    assertThat(given.keySet())
        .containsExactlyInAnyOrderElementsOf(expected.keySet());
    assertThat(given.equals(expected))
        .isTrue();
  }

  private static Map<String, String> withTheSocketDirectory(Map<String, String> proxySet) {
    Map<String, String> given = new HashMap<>(proxySet);
    given.put(SessionSocketDirectory.ENVIRONMENT_NAME, SOCKET_DIRECTORY.toString());
    return given;
  }

  static Stream<Arguments> launchers() {
    return Stream.of(
        Arguments.of(Named.<Function<SandboxLaunchRequest, ProcessBuilder>>of("macOS", request ->
            OsSandboxedProcessLauncher.processBuilder(request, List.of("never-started"), "http://127.0.0.1:4711", SOCKET_DIRECTORY)),
            withTheSocketDirectory(InheritanceDecoys.macOsProxySet("http://127.0.0.1:4711"))),
        Arguments.of(Named.<Function<SandboxLaunchRequest, ProcessBuilder>>of("Linux", request ->
            BwrapSandboxedProcessLauncher.processBuilder(request, List.of("never-started"))),
            InheritanceDecoys.linuxProxySet("http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT))
    );
  }

  private static Map<String, String> environmentOf(Map<String, String> held, SandboxLaunchRequestBuilder request) {
    ProcessBuilder builder = BwrapSandboxedProcessLauncher.processBuilder(builder()
        .build(), List.of("never-started"));
    Map<String, String> environment = builder.environment();
    environment.clear();
    environment.putAll(held);
    return PayloadEnvironment.given(builder, request.build(), PayloadEnvironment.LINUX, PROXY)
        .environment();
  }

  private static SandboxLaunchRequestBuilder builder() {
    return SandboxLaunchRequest.command("agent", "run")
        .sandboxRoot(Path.of("/tmp/workspace"))
        .logFile(new File("/tmp/launch.log"));
  }
}
