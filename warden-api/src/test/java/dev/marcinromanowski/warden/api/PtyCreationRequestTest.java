package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class PtyCreationRequestTest {
  @ParameterizedTest
  @EnumSource(TerminalMode.class)
  void terminalAttachmentDoesNotGrantPayloadPtyCreation(TerminalMode mode) {
    var request = request(mode)
        .build();
    assertThat(request.ownPtyReadingUsersTerminalsAllowed())
        .isFalse();
  }

  @ParameterizedTest
  @EnumSource(TerminalMode.class)
  void payloadPtyCreationRequiresAnExplicitRequest(TerminalMode mode) {
    var request = request(mode)
        .allowOwnPtyReadingUsersTerminals(true)
        .build();
    assertThat(request.ownPtyReadingUsersTerminalsAllowed())
        .isTrue();
  }

  private SandboxLaunchRequestBuilder request(TerminalMode mode) {
    var builder = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .logFile(Path.of("/work/output.log")
        .toFile())
        .terminalMode(mode);
    if (mode == TerminalMode.EMBEDDED) {
      builder.embeddedTerminal(_ -> {
        throw new java.io.IOException("not invoked by request construction");
      });
    }
    return builder;
  }

  @Test
  void theCallerCanRevokeTheOptionalGrantBeforeBuilding() {
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .terminalMode(TerminalMode.INHERIT)
        .allowOwnPtyReadingUsersTerminals(true)
        .allowOwnPtyReadingUsersTerminals(false)
        .build();
    assertThat(request.ownPtyReadingUsersTerminalsAllowed())
        .isFalse();
  }
}
