package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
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
        ), "PrivilegedProcesses starting sudo", ranNothing(UNREACHABLE.resolve("sudo"))),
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
                "http://127.0.0.1:1080",
                UNREACHABLE,
                _ -> {}
            )
        ), "OsSandboxedProcessLauncher starting sandbox-exec",
            UNREACHABLE.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY)
                .toString()),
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
        ), "BwrapSandboxedProcessLauncher starting bwrap", ranNothing(UNREACHABLE.resolve("bwrap")))
    );
  }

  private static String ranNothing(Path tool) {
    return "Cannot run program \"" + tool + "\"";
  }

  @Test
  void refusesOnTheVeryPropertyAndValueTheSessionGuardSets() {
    assertThat(ProcessStartPolicy.PROPERTY)
        .isEqualTo(KernelEnvironment.PROCESS_START_PROPERTY);
    assertThat(ProcessStartPolicy.REFUSE)
        .isEqualTo(KernelEnvironment.REFUSE_PROCESS_START);
  }

  @Test
  void refusesEveryProcessStartInEveryTaskButAnEnforcementGate() {
    assertThat(previous)
        .isEqualTo(KernelEnvironment.REFUSE_PROCESS_START);
  }

  @Test
  void refusesTheProfileCheckBeforeStartingItsHelperWhileProcessStartIsRefused() {
    System.setProperty(PROCESS_START, KernelEnvironment.REFUSE_PROCESS_START);

    assertThatThrownBy(() -> SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(UNREACHABLE.resolve("sandbox-exec"), UNREACHABLE),
        UNREACHABLE.getParent(), Duration.ofSeconds(1)))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden.processStart=refuse forbids SeatbeltProfileValidator starting sandbox-exec")
        .hasNoCause();
  }

  @ParameterizedTest
  @MethodSource("startSites")
  void refusesBeforeStartingAnythingWhileProcessStartIsRefused(ThrowingCallable start, String siteAndTool, String refusal) {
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
      String refusal
  ) {
    assertThat(UNREACHABLE)
        .doesNotExist();
    System.clearProperty(PROCESS_START);

    assertThatThrownBy(start)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to start")
        .cause()
        .isInstanceOf(IOException.class)
        .hasMessageStartingWith(refusal);
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "allow", "REFUSE", "refuse "})
  void triesTheStartWhateverElseThePropertySays(String value) {
    Path helper = UNREACHABLE.resolve("helper");
    assertThat(helper)
        .doesNotExist();
    System.setProperty(PROCESS_START, value);

    assertThatThrownBy(() -> PrivilegedProcesses.start(List.of(helper.toString())))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to start")
        .hasCauseInstanceOf(IOException.class);
  }

  @Test
  void linuxLaunchIsRefusedBeforeItChecksTheInstallOrOpensItsSession(@TempDir Path scratch) {
    System.setProperty(PROCESS_START, KernelEnvironment.REFUSE_PROCESS_START);
    List<String> diagnostics = new ArrayList<>();
    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(diagnostics::add, new KernelBwrapLaunchHost());
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();

    assertThatThrownBy(() -> launcher.launch(request))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden.processStart=refuse forbids BwrapSandboxedProcessLauncher starting bwrap")
        .hasNoSuppressedExceptions();
    assertThat(diagnostics)
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void macOsLaunchIsRefusedBeforeItStartsItsProxy() {
    System.setProperty(PROCESS_START, KernelEnvironment.REFUSE_PROCESS_START);
    List<String> diagnostics = new ArrayList<>();

    assertThatThrownBy(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add).launch(unreachableRequest()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden.processStart=refuse forbids OsSandboxedProcessLauncher starting sandbox-exec")
        .hasNoSuppressedExceptions();
    assertThat(diagnostics)
        .isEmpty();
  }

  @Test
  void jvmForkedWithTheMarkerInItsEnvironmentReadsAsGateExactlyWhereTheMachinePermitsKernelWorkAndIsNeverRefused(
      @TempDir Path scratch
  ) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), ForkedMarkerProbe.class.getName());

    String output = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of("JAVA_TOOL_OPTIONS",
        "-D" + KernelEnvironment.ENFORCEMENT_GATE_PROPERTY + "=" + KernelEnvironment.IN_ENFORCEMENT_GATE)), Duration.ofSeconds(60),
        command)
        .output();

    assertThat(output.lines()
        .filter(line -> line.startsWith("kernelToolStarts="))
        .toList())
        .containsExactly("kernelToolStarts=" + KernelEnvironment.permitsKernelWork() + " processStart=null production=unrefused");
  }

  @Test
  void jvmForkedWithNoMarkerReadsAsNoGateAndLeavesTheProductionLauncherUnrefused(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/usr/bin/env", "-u", "JAVA_TOOL_OPTIONS", "-u", "JDK_JAVA_OPTIONS", "-u", "_JAVA_OPTIONS",
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "-cp", System.getProperty("java.class.path"), ForkedMarkerProbe.class.getName());

    String output = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(60), command)
        .output();

    assertThat(output.lines()
        .filter(line -> line.startsWith("kernelToolStarts="))
        .toList())
        .containsExactly("kernelToolStarts=false processStart=null production=unrefused");
  }
}
