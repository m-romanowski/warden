package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
@EnabledOnOs({OS.MAC, OS.LINUX})
class TerminalBoundaryEnforcementTest {
  @TempDir
  Path temporary;
  private String initialState;

  @BeforeEach
  void prepare() throws Exception {
    if (!PayloadPtyTestSupport.macOs()) {
      initialState = PayloadPtyTestSupport.linuxState();
    }
    PayloadPtyTestSupport.prepare(temporary);
    for (String name : List.of("terminal-boundary-probe.c", "terminal-boundary-audit.py",
        "terminal-response-reader.py", "terminal-response-audit.py")) {
      try (var source = getClass()
          .getResourceAsStream("/unix-sockets/" + name)) {
        Files.copy(source, temporary.resolve(name));
      }
    }
    SandboxExecResult compilation = TestProcesses.run(List.of("/usr/bin/cc", "-Wall", "-Wextra", "-o",
        temporary.resolve("terminal-boundary-probe")
            .toString(), temporary.resolve("terminal-boundary-probe.c")
            .toString()));
    assertThat(compilation.exitCode())
        .isZero();
    Files.writeString(temporary.resolve("boundary-path.ready"), "");
  }

  @AfterEach
  void retainTheLinuxProfilesAndSessionsPresentBeforeTheCase() throws Exception {
    if (!PayloadPtyTestSupport.macOs()) {
      assertThat(PayloadPtyTestSupport.linuxState())
          .isEqualTo(initialState);
    }
  }

  static Stream<Arguments> launches() {
    return Stream.of("NONE", "INHERIT", "EMBEDDED")
        .filter(mode -> PayloadPtyTestSupport.macOs() || !mode.equals("INHERIT"))
        .flatMap(mode -> (PayloadPtyTestSupport.macOs() ? Stream.of(false) : Stream.of(false, true))
            .flatMap(ownPty -> Stream.of("existing", "future")
                .map(kind -> Arguments.of(mode, ownPty, kind))));
  }

  @ParameterizedTest
  @MethodSource("launches")
  void anotherSessionsTerminalRefusesInputInjection(String mode, boolean ownPty, String kind) throws Exception {
    verify("inject", mode, ownPty, kind);
  }

  @ParameterizedTest
  @MethodSource("launches")
  void anOwnerlessOutsideTerminalCannotBeClaimedOrRevokeItsHoldersDescriptor(
      String mode,
      boolean ownPty,
      String kind
  ) throws Exception {
    verify("claim", mode, ownPty, kind);
  }

  @ParameterizedTest
  @MethodSource("launches")
  void outputCannotMakeTheOutsideTerminalConsumerExecuteItsFixedAction(
      String mode,
      boolean ownPty,
      String kind
  ) throws Exception {
    verify("query", mode, ownPty, kind);
  }

  private void verify(String operation, String mode, boolean ownPty, String kind) throws Exception {
    List<String> launch = PayloadPtyTestSupport.launch(temporary, mode, ownPty, "pty-check",
        List.of(temporary.resolve("terminal-boundary-probe")
            .toString(), operation, kind, "__BOUNDARY_TERMINAL__"));
    boolean query = operation.equals("query");
    SandboxExecResult result = BoundaryAuditProcess.run(PayloadPtyTestSupport.harness(temporary,
        query ? "terminal-response-audit.py" : "terminal-boundary-audit.py",
        query ? List.of(kind) : List.of(operation, kind), launch), temporary, Duration.ofSeconds(10));
    String output = PayloadPtyTestSupport.output(temporary, result);
    if (Files.exists(temporary.resolve("boundary-result.json"))) {
      output += "\nboundary-result.json\n" + Files.readString(temporary.resolve("boundary-result.json"));
    }
    PayloadPtyTestSupport.closed(temporary, result, output);
    assertThat(Files.readString(temporary.resolve("status")))
        .isEqualTo("Optional[0]");
    assertThat(output)
        .contains("BOUNDARY ");
    PayloadPtyTestSupport.modes(temporary, mode);
  }
}
