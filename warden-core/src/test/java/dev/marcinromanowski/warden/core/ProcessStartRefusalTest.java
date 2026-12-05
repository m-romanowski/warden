package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class ProcessStartRefusalTest {

  private static final String PROCESS_START = KernelEnvironment.PROCESS_START_PROPERTY;
  private static final Path UNREACHABLE = Path.of("/nonexistent-warden-process-start-probe");

  private String previous;

  @BeforeEach
  void rememberTheProperty() {
    previous = System.getProperty(PROCESS_START);
  }

  @AfterEach
  void restoreTheProperty() {
    if (previous == null) {
      System.clearProperty(PROCESS_START);
    } else {
      System.setProperty(PROCESS_START, previous);
    }
  }

  private static SandboxLaunchRequest unreachableRequest() {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(UNREACHABLE)
        .workingDirectory(UNREACHABLE.toFile())
        .logFile(UNREACHABLE.resolve("launch.log")
            .toFile())
        .build();
  }

  static Stream<Arguments> startSites() {
    return Stream.of(
        Arguments.of(Named.of(
            "the root policy helper",
            (ThrowingCallable) () -> PrivilegedProcesses.start(List.of(
                UNREACHABLE.resolve("sudo")
                    .toString(),
                UNREACHABLE.resolve("helper")
                    .toString(),
                "load"
            ))
        ), "PrivilegedProcesses starting sudo", UNREACHABLE.resolve("sudo")),
        Arguments.of(Named.of(
            "sandbox-exec",
            (ThrowingCallable) () -> OsSandboxedProcessLauncher.startProcess(
                unreachableRequest(),
                List.of(
                    UNREACHABLE.resolve("sandbox-exec")
                        .toString(),
                    "-f",
                    UNREACHABLE.resolve("profile.sb")
                        .toString(),
                    "/bin/sh"
                ),
                1080
            )
        ), "OsSandboxedProcessLauncher starting sandbox-exec", UNREACHABLE.resolve("sandbox-exec")),
        Arguments.of(Named.of(
            "bwrap",
            (ThrowingCallable) () -> BwrapSandboxedProcessLauncher.startProcess(
                unreachableRequest(),
                List.of(
                    UNREACHABLE.resolve("bwrap")
                        .toString(),
                    "--ro-bind",
                    UNREACHABLE.toString()
                )
            )
        ), "BwrapSandboxedProcessLauncher starting bwrap", UNREACHABLE.resolve("bwrap"))
    );
  }

  @Test
  void refusesOnTheVeryPropertyAndValueTheSessionGuardSets() {
    assertThat(ProcessStartPolicy.PROPERTY)
        .isEqualTo(KernelEnvironment.PROCESS_START_PROPERTY);
    assertThat(ProcessStartPolicy.REFUSE)
        .isEqualTo(KernelEnvironment.REFUSE_PROCESS_START);
  }

  @ParameterizedTest
  @MethodSource("startSites")
  void refusesBeforeStartingAnythingWhileProcessStartIsRefused(ThrowingCallable start, String siteAndTool, Path tool) {
    System.setProperty(PROCESS_START, KernelEnvironment.REFUSE_PROCESS_START);

    assertThatThrownBy(start)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden.processStart=refuse forbids " + siteAndTool)
        .hasNoCause();
  }

  @ParameterizedTest
  @MethodSource("startSites")
  void triesTheStartOfAnUnreachableToolWhenNothingSetsTheProperty(
      ThrowingCallable start,
      String siteAndTool,
      Path tool
  ) {
    System.clearProperty(PROCESS_START);

    assertThatThrownBy(start)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to start")
        .cause()
        .isInstanceOf(IOException.class)
        .hasMessageStartingWith("Cannot run program \"" + tool + "\"");
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "allow", "REFUSE", "refuse "})
  void triesTheStartWhateverElseThePropertySays(String value) {
    System.setProperty(PROCESS_START, value);

    assertThatThrownBy(() -> PrivilegedProcesses.start(List.of(UNREACHABLE.resolve("helper")
        .toString())))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to start")
        .hasCauseInstanceOf(IOException.class);
  }
}
