package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class LinuxPayloadPtyEnforcementTest {
  @TempDir
  Path temporary;
  private String initialState;

  @BeforeEach
  void prepare() throws Exception {
    initialState = PayloadPtyTestSupport.linuxState();
    PayloadPtyTestSupport.prepare(temporary);
  }

  @AfterEach
  void retainOnlyTheProfilesAndSessionsPresentBeforeTheCase() throws Exception {
    assertThat(PayloadPtyTestSupport.linuxState())
        .isEqualTo(initialState);
  }

  @ParameterizedTest
  @CsvSource({"NONE,false,node", "NONE,true,node", "EMBEDDED,false,node", "EMBEDDED,true,node",
      "NONE,false,paths", "NONE,true,paths", "EMBEDDED,false,paths", "EMBEDDED,true,paths",
      "NONE,false,script", "NONE,true,script", "EMBEDDED,false,script", "EMBEDDED,true,script"})
  void privatePtyAllocationFollowsThePublicOptionInBothAcceptedModes(
      String mode,
      boolean ownPty,
      String operation
  ) throws Exception {
    List<String> payload = switch (operation) {
      case "node" -> List.of(temporary.resolve("pty-capability-probe")
          .toString(), "node");
      case "paths" -> List.of(temporary.resolve("payload-pty-probe")
          .toString(), "paths");
      default -> List.of("/usr/bin/script", "-q", "-e", "-c",
          "test -t 0 && test -t 1 && test -t 2 && stty -g < /dev/tty > /dev/null && echo SCRIPT_READY", "/dev/null");
    };
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.launch(temporary, mode, ownPty, "pty-check", payload));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    if (operation.equals("paths")) {
      assertThat(output)
          .contains("ALLOC_PATH=/dev/ptmx", "ALLOC_PATH=/dev/pts/ptmx", "NULL_USABLE=1")
          .contains(mode.equals("NONE") ? "STDIO=000" : "STDIO=111");
      if (ownPty) {
        assertThat(output)
            .contains("ALLOC_PATH=/dev/ptmx OPEN=1 GRANT=0", "ALLOC_PATH=/dev/pts/ptmx OPEN=1 GRANT=0");
      } else {
        assertThat(output)
            .doesNotContain("GRANT=0");
      }
    } else if (ownPty) {
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[0]");
      assertThat(output)
          .contains(operation.equals("node") ? "OWN_PTY_GOT:FAKE-OWN-PTY" : "SCRIPT_READY");
    } else {
      assertThat(Files.readString(temporary.resolve("status")))
          .isNotEqualTo("Optional[0]");
      assertThat(output)
          .doesNotContain("OWN_PTY_GOT:FAKE-OWN-PTY", "SCRIPT_READY");
    }
    PayloadPtyTestSupport.modes(temporary, mode);
  }

  @ParameterizedTest
  @CsvSource({"NONE,false,existing", "NONE,true,existing", "EMBEDDED,false,existing", "EMBEDDED,true,existing",
      "NONE,false,future", "NONE,true,future", "EMBEDDED,false,future", "EMBEDDED,true,future"})
  void privateDevptsDoesNotExposeTheDecoyHostTerminal(
      String mode,
      boolean ownPty,
      String kind
  ) throws Exception {
    Files.writeString(temporary.resolve("late-terminal-path.ready"), "");
    List<String> launch = PayloadPtyTestSupport.launch(temporary, mode, ownPty, "pty-check",
        List.of(temporary.resolve("pty-capability-probe")
            .toString(), kind.equals("future") ? "other-file" : "other", "__OTHER_TERMINAL__"));
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.harness(temporary, "other-terminal-harness.py",
        List.of(kind), launch));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    assertThat(output)
        .contains("TERMINAL_OPEN_READ=0", "TERMINAL_OPEN_WRITE=0", "TERMINAL_OPEN_READ_WRITE=0")
        .doesNotContain("TERMINAL_READ=FAKE-OTHER-TERMINAL");
    assertThat(Files.readString(temporary.resolve("other-reader-output")))
        .contains("FAKE-OTHER-TERMINAL");
    assertThat(Files.readString(temporary.resolve("other-terminal-output")))
        .doesNotContain("FAKE-TERMINAL-WRITE");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void inheritKeepsItsRefusalReasonForEitherPtyOption(boolean ownPty) throws Exception {
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.launch(temporary, "INHERIT", ownPty,
        "pty-check", List.of("/usr/bin/true")));
    assertThat(result.exitCode())
        .isNotZero();
    assertThat(result.output())
        .contains("Linux INHERIT", "Ctrl-C");
    assertThat(temporary.resolve("payload.pid"))
        .doesNotExist();
  }
}
