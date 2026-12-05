package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class TestProcessesTest {

  private static final String UNREACHABLE = "/nonexistent-warden-test-processes-probe/";

  static Stream<Arguments> commandsNamingKernelTools() {
    return Stream.of("sandbox-exec", "bwrap", "aa-exec", "sudo", "apparmor_parser")
        .flatMap(tool -> Stream.of(
            Arguments.of(tool, List.of(tool)),
            Arguments.of(tool, List.of("/usr/bin/" + tool, "-f", "secret-profile.sb")),
            Arguments.of(tool, List.of("/usr/bin/script", "-q", "/dev/null", "/opt/tools/" + tool, "/bin/true")),
            Arguments.of(tool, List.of("/usr/bin/env", "./" + tool)),
            Arguments.of(tool, List.of("/USR/BIN/" + tool.toUpperCase(Locale.ROOT), "-f", "secret-profile.sb")),
            Arguments.of(tool, List.of("/bin/sh", "-c", "exec " + tool + " -f secret-profile.sb /bin/true"))
        ));
  }

  @ParameterizedTest
  @MethodSource("commandsNamingKernelTools")
  void refusesCommandsWithKernelToolArgumentsOutsideKernelEnvironments(String tool, List<String> command) {
    assertThatThrownBy(() -> TestProcesses.refuseKernelToolsOutsideKernelEnvironment(command, false))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("TestProcesses refuses " + tool + " started from TestProcessesTest."
            + "refusesCommandsWithKernelToolArgumentsOutsideKernelEnvironments:")
        .hasMessageNotContaining("secret-profile.sb")
        .hasMessageNotContaining("/opt/tools")
        .hasMessageNotContaining("/dev/null");
  }

  @ParameterizedTest
  @MethodSource("commandsNamingKernelTools")
  void startsCommandsNamingKernelToolsInKernelEnvironments(String tool, List<String> command) {
    assertThatNoException()
        .isThrownBy(() -> TestProcesses.refuseKernelToolsOutsideKernelEnvironment(command, true));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/bin/sh", "sudoers", "visudo", "pseudo", "bwrap2", "my-sudo", "sandbox-exec.sb",
      "/x/sudo.sh", "cc"})
  void startsCommandsWithNoKernelToolArgument(String argument) {
    List<String> command = List.of("/usr/bin/env", argument);

    assertThatNoException()
        .isThrownBy(() -> TestProcesses.refuseKernelToolsOutsideKernelEnvironment(command, false));
  }

  @Test
  void runsKernelToolsOnlyWhereThisMachineIsKernelEnvironment() {
    Class<? extends Exception> outcome = KernelEnvironment.permitsKernelWork()
        ? IOException.class
        : IllegalStateException.class;
    List<String> sudo = List.of(UNREACHABLE + "sudo");
    List<String> bwrap = List.of(UNREACHABLE + "bwrap");
    List<String> sandboxExec = List.of(UNREACHABLE + "sandbox-exec");
    File input = new File(UNREACHABLE + "input");

    assertThatThrownBy(() -> TestProcesses.run(sudo))
        .isInstanceOf(outcome);
    assertThatThrownBy(() -> TestProcesses.start(bwrap))
        .isInstanceOf(outcome);
    assertThatThrownBy(() -> TestProcesses.start(sandboxExec, input))
        .isInstanceOf(outcome);
  }
}
