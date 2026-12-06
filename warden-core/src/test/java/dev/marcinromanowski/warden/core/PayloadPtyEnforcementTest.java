package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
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
class PayloadPtyEnforcementTest {
  @TempDir
  Path temporary;
  private String initialState;

  @BeforeEach
  void prepare() throws Exception {
    if (!PayloadPtyTestSupport.macOs()) {
      initialState = PayloadPtyTestSupport.linuxState();
    }
    PayloadPtyTestSupport.prepare(temporary);
  }

  @AfterEach
  void retainTheLinuxProfilesAndSessionsPresentBeforeTheCase() throws Exception {
    if (!PayloadPtyTestSupport.macOs()) {
      assertThat(PayloadPtyTestSupport.linuxState())
          .isEqualTo(initialState);
    }
  }

  @ParameterizedTest
  @CsvSource({"NONE,vim", "NONE,less", "EMBEDDED,vim", "EMBEDDED,less"})
  void ownScriptPtyTuisDrawReadKeysAndExit(String mode, String tool) throws Exception {
    List<String> payload = new ArrayList<>(List.of(temporary.resolve("payload-pty-probe")
        .toString(), "relay-tui", tool, "/usr/bin/script", "-q"));
    if (PayloadPtyTestSupport.macOs()) {
      payload.add("/dev/null");
      payload.add("/usr/bin/" + tool);
      payload.addAll(tool.equals("vim") ? List.of("-u", "NONE", "-i", "NONE", "-n", "document")
          : List.of("-+F", "document"));
    } else {
      payload.addAll(List.of("-e", "-c", tool.equals("vim") ? "exec /usr/bin/vim -u NONE -i NONE -n document"
          : "exec /usr/bin/less -+F document", "/dev/null"));
    }
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.launch(temporary, mode, true, "pty-check", payload));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    assertThat(output)
        .contains("TUI_DRAWN=1 TUI_KEYS_SENT=1 TUI_STATUS=0");
    assertThat(Files.readString(temporary.resolve("status")))
        .isEqualTo("Optional[0]");
    PayloadPtyTestSupport.modes(temporary, mode);
  }

  @ParameterizedTest
  @CsvSource({"NONE,close,group", "NONE,root-exits,group", "EMBEDDED,close,group", "EMBEDDED,root-exits,group",
      "NONE,close,session", "NONE,root-exits,session", "EMBEDDED,close,session", "EMBEDDED,root-exits,session"})
  void anOwnPtyLeavesNoLiveHolderOrMasterAfterCloseOrRootExit(
      String mode,
      String scenario,
      String childStyle
  ) throws Exception {
    List<String> launch = PayloadPtyTestSupport.launch(temporary, mode, true, "pty-check",
        List.of(temporary.resolve("payload-pty-probe")
            .toString(), "hold", temporary.toString(), scenario, childStyle));
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.harness(temporary, "pty-lifetime-audit.py",
        List.of(scenario, childStyle), launch));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    if (scenario.equals("root-exits")) {
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[0]");
    }
    PayloadPtyTestSupport.modes(temporary, mode);
  }

  @ParameterizedTest
  @ValueSource(strings = {"NONE", "EMBEDDED"})
  void anOwnPtyStillRefusesInputInjection(String mode) throws Exception {
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.launch(temporary, mode, true, "pty-check",
        List.of(temporary.resolve("payload-pty-probe")
            .toString(), "own-inject")));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    assertThat(Files.readString(temporary.resolve("status")))
        .isEqualTo("Optional[0]");
    assertThat(output)
        .contains("OWN_PTY_STDIO=111", "TIOCSTI_RESULT=-1");
    if (PayloadPtyTestSupport.macOs()) {
      assertThat(output)
          .contains("TIOCSTI_RESULT=-1 errno=1");
    }
  }

}
