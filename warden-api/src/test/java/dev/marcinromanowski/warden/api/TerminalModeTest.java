package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class TerminalModeTest {
  @Test
  void headlessRequestsRequireTheirLogs() {
    assertThatThrownBy(() -> SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .build())
        .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("logFile");
  }

  @Test
  void inheritedTerminalStreamsNeedNoLog() {
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .terminalMode(TerminalMode.INHERIT)
            .build();
    assertThat(request.terminalMode())
        .isEqualTo(TerminalMode.INHERIT);
    assertThat(request.logFile())
        .isNull();
  }

  @Test
  void anEmbedderCanSupplyItsPtyBackendThroughThePublicRequest() {
    EmbeddedTerminalStarter starter = _ -> {
      throw new java.io.IOException("backend unavailable");
    };
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .embeddedTerminal(starter)
            .build();
    assertThat(request.terminalMode())
        .isEqualTo(TerminalMode.EMBEDDED);
    assertThat(request.embeddedTerminalStarter())
        .contains(starter);
  }

  @Test
  void embeddedModeRequiresItsPtyBackend() {
    assertThatThrownBy(() -> SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .terminalMode(TerminalMode.EMBEDDED)
            .build())
        .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("PTY starter");
  }
}
