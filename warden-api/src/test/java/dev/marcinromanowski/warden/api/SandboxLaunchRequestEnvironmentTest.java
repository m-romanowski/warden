package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SandboxLaunchRequestEnvironmentTest {

  private static final String VALUE = "FAKE-DECOY-NOT-REAL-aaaa";

  @Test
  void textOfRequestNamesItsVariablesInOrderAndHoldsNoValue() {
    SandboxLaunchRequest request = builder()
        .environment(Map.of("SECRET_B", VALUE, "SECRET_A", VALUE))
        .build();

    assertThat(request.environmentVariables())
        .containsOnly(Map.entry("SECRET_A", VALUE), Map.entry("SECRET_B", VALUE));
    assertThat(request.toString())
        .contains("environmentVariables=[SECRET_A, SECRET_B]")
        .doesNotContain(VALUE);
  }

  @Test
  void textOfRequestStillNamesItsOtherComponents() {
    SandboxLaunchRequest request = builder()
        .workingDirectory(new File("/tmp/work"))
        .allowNetwork("api.example.com", "remote service")
        .mountReadOnly(Path.of("/opt/toolchain"))
        .build();

    assertThat(request.toString())
        .startsWith("SandboxLaunchRequest[command=[agent, run], workingDirectory=/tmp/work, environmentVariables=[], ")
        .contains("logFile=/tmp/launch.log", "filesystemRules=[]", "networkRules=" + request.networkRules(), "sandboxRoot=/tmp/workspace",
            "pathMounts=" + request.pathMounts(), "controlPlaneHint=Optional.empty", "networkAskHandler=Optional.empty")
        .endsWith("timeouts=" + request.timeouts() + ", limits=" + request.limits() + "]");
  }

  @Test
  void textOfRequestNamesEveryComponent() {
    SandboxLaunchRequest request = builder()
        .build();

    assertThat(Arrays.stream(SandboxLaunchRequest.class.getRecordComponents())
        .map(component -> component.getName() + "="))
        .allSatisfy(name -> assertThat(request.toString())
            .contains(name));
  }

  @Test
  void variableNameHoldingAnEqualsSignIsRefusedAtBuildWithoutWhatFollowsTheSign() {
    SandboxLaunchRequestBuilder builder = builder()
        .environment("SECRET=" + VALUE, VALUE);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("environment variable name \"SECRET=...\" must not contain '='");
  }

  @Test
  void variableNameHoldingAnEqualsSignIsRefusedAtBuildWhenItCameWithTheWholeMap() {
    SandboxLaunchRequestBuilder builder = builder()
        .environment(Map.of("=SECRET", VALUE));

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("environment variable name must not contain '='");
  }

  @Test
  void variableNameHoldingAnEqualsSignBehindWhatIsNoNameIsRefusedAtBuildWithNoTextOfIt() {
    SandboxLaunchRequestBuilder builder = builder()
        .environment(VALUE + "=", VALUE);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("environment variable name must not contain '='");
  }

  @Test
  void emptyVariableNameIsRefusedAtBuild() {
    SandboxLaunchRequestBuilder builder = builder()
        .environment(Map.of("", VALUE));

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("environment variable name must not be blank");
  }

  @Test
  void variableWithNoNameIsRefusedAtBuild() {
    Map<String, String> environment = new HashMap<>();
    environment.put(null, VALUE);
    SandboxLaunchRequestBuilder builder = builder()
        .environment(environment);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("environment variable name must not be blank");
  }

  @Test
  void variableWithNoValueIsRefusedAtBuild() {
    Map<String, String> environment = new HashMap<>();
    environment.put("NAME", null);
    SandboxLaunchRequestBuilder builder = builder()
        .environment(environment);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("environment variable value must not be blank");
  }

  @Test
  void environmentOfTheRequestCannotBeChangedThroughWhatItGives() {
    SandboxLaunchRequest request = builder()
        .environment("NAME", VALUE)
        .build();
    Map<String, String> given = request.environmentVariables();

    assertThatThrownBy(() -> given.put("NAME", "changed"))
        .isInstanceOf(UnsupportedOperationException.class);
    assertThat(request.environmentVariables())
        .containsExactly(Map.entry("NAME", VALUE));
  }

  private static SandboxLaunchRequestBuilder builder() {
    return SandboxLaunchRequest.command("agent", "run")
        .sandboxRoot(Path.of("/tmp/workspace"))
        .logFile(new File("/tmp/launch.log"));
  }
}
