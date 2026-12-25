package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class InheritedEnvironmentTest {

  private static final String VALUE = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final String NOT_EXACT = "cannot inherit one of the names given, which is not shown because it may be a value: names are"
      + " exact, letters, digits and underscores, not starting with a digit. Name each variable";
  private static final Set<String> DEFAULT = Set.of("PATH", "HOME", "USER", "LOGNAME", "TERM", "COLORTERM", "TZ", "LANG", "LANGUAGE",
      "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_COLLATE", "LC_NUMERIC", "LC_TIME", "LC_MONETARY");

  @Test
  void defaultHoldsExactlyTheDecidedNamesAndNobodyChangesIt() {
    assertThat(SandboxLaunchRequest.DEFAULT_INHERITED_ENVIRONMENT_VARIABLES)
        .containsExactlyInAnyOrderElementsOf(DEFAULT)
        .isUnmodifiable();
  }

  @Test
  void requestThatNamesNothingInheritsTheDefault() {
    assertThat(builder()
        .build()
        .inheritedEnvironmentVariables())
        .containsExactlyInAnyOrderElementsOf(DEFAULT)
        .isUnmodifiable();
  }

  @Test
  void namesAddToTheDefaultAndToEarlierNamesAndNeverReplaceThem() {
    SandboxLaunchRequest request = builder()
        .inheritEnvironment("SECRET_A", "_b2")
        .inheritEnvironment()
        .inheritEnvironment("LD_PRELOAD", "PATH")
        .build();

    assertThat(request.inheritedEnvironmentVariables())
        .containsAll(DEFAULT)
        .contains("SECRET_A", "_b2", "LD_PRELOAD")
        .hasSize(DEFAULT.size() + 3);
  }

  @Test
  void requestBuiltFromItsComponentsStillInheritsTheDefault() {
    SandboxLaunchRequest request = fromComponents(Set.of());

    assertThat(request.inheritedEnvironmentVariables())
        .containsExactlyInAnyOrderElementsOf(DEFAULT);
  }

  @Test
  void requestBuiltFromItsComponentsRefusesTheSameNames() {
    assertThatThrownBy(() -> fromComponents(Set.of("SECRET_*")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(NOT_EXACT);
  }

  @Test
  void textOfRequestNamesWhatItInherits() {
    assertThat(builder()
        .inheritEnvironment("SECRET_A")
        .build()
        .toString())
        .contains("inheritedEnvironmentVariables=[COLORTERM, HOME, LANG, LANGUAGE, LC_ALL, LC_COLLATE, LC_CTYPE, LC_MESSAGES,"
            + " LC_MONETARY, LC_NUMERIC, LC_TIME, LOGNAME, PATH, SECRET_A, TERM, TZ, USER]");
  }

  @Test
  void namedVariableLeavesNoValueInTheRequest() {
    SandboxLaunchRequest request = builder()
        .inheritEnvironment("PATH")
        .build();

    assertThat(request.environmentVariables())
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"SECRET_*", "", " ", " SECRET", "SECRET ", "1SECRET", "SECRET-A", "SECRET.A", "SECRÉT", "SECRET\n", "*",
      VALUE, "SECRET=" + VALUE, "SECRET=", VALUE + "_proxy"})
  void nameThatIsNotExactIsRefusedAtBuildWithNoTextOfIt(String name) {
    assertRefused(name, NOT_EXACT);
  }

  @ParameterizedTest
  @ValueSource(strings = {"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "Https_Proxy", "NO_PROXY", "no_proxy", "ALL_PROXY",
      "npm_config_proxy"})
  void proxyVariableIsRefusedAtBuildInAnyCase(String name) {
    assertRefused(name, "cannot inherit " + name + ": the sandbox reaches the network through warden's own proxy only, so no proxy"
        + " variable of this JVM is passed on");
  }

  @Test
  void workingDirectoryOfTheJvmIsRefusedAtBuild() {
    assertRefused("PWD", "cannot inherit PWD: it names this JVM's directory and not the sandboxed process's. Set workingDirectory");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void loaderVariableOfMacOsIsRefusedAtBuildOnMacOs() {
    assertRefused("DYLD_INSERT_LIBRARIES", "cannot inherit DYLD_INSERT_LIBRARIES: on macOS the program that applies the sandbox would load"
        + " what it names before the sandbox holds");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void loaderVariableOfMacOsIsAnOrdinaryNameAtBuildOnLinux() {
    assertThat(builder()
        .inheritEnvironment("DYLD_INSERT_LIBRARIES")
        .build()
        .inheritedEnvironmentVariables())
        .contains("DYLD_INSERT_LIBRARIES");
  }

  @Test
  void loaderVariableOfMacOsIsRefusedOnlyWhereThePlatformIsMacOs() {
    Set<String> named = Set.of("DYLD_LIBRARY_PATH");

    assertThatThrownBy(() -> InheritedEnvironment.defaultAnd(named, true))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("cannot inherit DYLD_LIBRARY_PATH");
    assertThat(InheritedEnvironment.defaultAnd(named, false))
        .contains("DYLD_LIBRARY_PATH");
  }

  @ParameterizedTest
  @ValueSource(strings = {"pwd", "OLDPWD", "PWD_A", "PROXY", "HTTP_PROXY_A", "LD_PRELOAD", "dyld_a", "A_DYLD_B", "SHELL", "TMPDIR"})
  void namesBesideTheRefusedOnesAreTaken(String name) {
    assertThat(builder()
        .inheritEnvironment(name)
        .build()
        .inheritedEnvironmentVariables())
        .contains(name)
        .hasSize(DEFAULT.size() + 1);
  }

  @Test
  void namesThatAreNullAreRefused() {
    SandboxLaunchRequestBuilder builder = builder();

    assertThatThrownBy(() -> builder.inheritEnvironment((String[]) null))
        .isInstanceOf(NullPointerException.class);
    assertThatThrownBy(() -> builder.inheritEnvironment("SECRET_A", null))
        .isInstanceOf(NullPointerException.class);
  }

  private static void assertRefused(String name, String message) {
    SandboxLaunchRequestBuilder builder = builder()
        .inheritEnvironment(name);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(message);
  }

  private static SandboxLaunchRequest fromComponents(Set<String> inherited) {
    return new SandboxLaunchRequest(
        List.of("agent"),
        null,
        Map.of(),
        inherited,
        new File("/tmp/launch.log"),
        TerminalMode.NONE,
        false,
        Optional.empty(),
        List.of(),
        List.of(),
        Path.of("/tmp/workspace"),
        List.of(),
        Optional.empty(),
        Optional.empty(),
        List.of(),
        SandboxTimeouts.defaults(),
        SandboxLimits.defaults()
    );
  }

  private static SandboxLaunchRequestBuilder builder() {
    return SandboxLaunchRequest.command("agent", "run")
        .sandboxRoot(Path.of("/tmp/workspace"))
        .logFile(new File("/tmp/launch.log"));
  }
}
