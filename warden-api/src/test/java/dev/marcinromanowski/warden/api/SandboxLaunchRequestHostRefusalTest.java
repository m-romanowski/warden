package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxLaunchRequestHostRefusalTest {

  private static final String VALUE = "FAKE-DECOY-NOT-REAL-aaaa";

  @ParameterizedTest
  @ValueSource(strings = {"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "MallocStackLogging", "MallocStackLoggingDirectory",
      "MallocStackLoggingNoCompact"})
  @EnabledOnOs(OS.MAC)
  void callerVariableTheProgramApplyingTheSandboxReadsIsRefusedAtBuildOnMacOs(String name) {
    SandboxLaunchRequestBuilder builder = builder()
        .environment(name, VALUE);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("cannot set " + name + ": on macOS ")
        .hasMessageNotContaining(VALUE);
  }

  @ParameterizedTest
  @ValueSource(strings = {"DYLD_INSERT_LIBRARIES", "MallocStackLoggingDirectory"})
  @EnabledOnOs(OS.MAC)
  void callerVariableTheProgramApplyingTheSandboxReadsIsRefusedWhenTheRequestIsBuiltFromItsComponentsOnMacOs(String name) {
    Map<String, String> environment = Map.of(name, VALUE);

    assertThatThrownBy(() -> fromComponents(environment))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("cannot set " + name + ": on macOS ");
  }

  @ParameterizedTest
  @ValueSource(strings = {"MallocNanoZone", "MallocScribble", "A_DYLD_B", "dyld_a", "LD_PRELOAD"})
  void callerVariableBesideTheRefusedOnesIsTakenOnEveryPlatform(String name) {
    assertThat(builder()
        .environment(name, VALUE)
        .build()
        .environmentVariables())
        .containsEntry(name, VALUE);
  }

  @ParameterizedTest
  @ValueSource(strings = {"DYLD_INSERT_LIBRARIES", "MallocStackLoggingDirectory"})
  void callerVariableTheProgramApplyingTheSandboxReadsIsRefusedOnlyWhereThePlatformIsMacOs(String name) {
    Map<String, String> environment = Map.of(name, VALUE);

    assertThatThrownBy(() -> SandboxLaunchRequest.normalizedEnvironment(environment, true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("cannot set " + name + ": on macOS ");
    assertThat(SandboxLaunchRequest.normalizedEnvironment(environment, false))
        .containsEntry(name, VALUE);
  }

  @ParameterizedTest
  @ValueSource(strings = {"MallocStackLogging", "MallocStackLoggingDirectory"})
  void inheritedStackLoggingVariableIsRefusedOnlyWhereThePlatformIsMacOs(String name) {
    Set<String> named = Set.of(name);

    assertThatThrownBy(() -> InheritedEnvironment.defaultAnd(named, true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("cannot inherit " + name + ": on macOS the program that applies the sandbox would write");
    assertThat(InheritedEnvironment.defaultAnd(named, false))
        .contains(name);
  }

  private static SandboxLaunchRequestBuilder builder() {
    return SandboxLaunchRequest.command("agent", "run")
        .logFile(new File("/tmp/launch.log"))
        .sandboxRoot(Path.of("/tmp/workspace"));
  }

  private static SandboxLaunchRequest fromComponents(Map<String, String> environment) {
    return new SandboxLaunchRequest(List.of("agent"), null, environment, Set.of(), new File("/tmp/launch.log"), TerminalMode.NONE,
        false, Optional.empty(), List.of(), List.of(), Path.of("/tmp/workspace"), List.of(), Optional.empty(), Optional.empty(),
        List.of(), SandboxTimeouts.defaults(), SandboxLimits.defaults());
  }
}
