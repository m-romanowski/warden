package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class MacOsOwnPtyRefusalTest {
  @ParameterizedTest
  @EnumSource(TerminalMode.class)
  void refusesBeforeStartingProxyPreparingSessionLoadingProfileOrCallingAnyBackend(
      TerminalMode mode,
      @TempDir Path temporary
  ) throws Exception {
    var diagnostics = new ArrayList<String>();
    var builder = SandboxLaunchRequest.command("/nonexistent-warden-own-pty-probe")
        .sandboxRoot(temporary)
        .logFile(temporary.resolve("payload.log")
        .toFile())
        .terminalMode(mode)
        .allowOwnPtyReadingUsersTerminals(true);
    if (mode == TerminalMode.EMBEDDED) {
      builder.embeddedTerminal(_ -> {
        throw new IllegalStateException("refused request reached embedded backend");
      });
    }
    var request = builder.build();
    var launcher = MacOsLaunchers.of(diagnostics::add,
        temporary,
        _ -> {
          throw new IllegalStateException("refused request prepared a profile");
        },
        (_, _, _) -> {
          throw new IllegalStateException("refused request loaded a profile");
        },
        (_, _, _, _, enroll) -> {
          throw new IllegalStateException("refused request called process backend");
        },
        new StubDirectoryAcl());
    String originalSystem = System.getProperty("os.name");
    try {
      System.setProperty("os.name", "Mac OS X");
      assertThatThrownBy(() -> launcher.launch(request))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessage("macOS refuses allowOwnPtyReadingUsersTerminals: no safe terminal-isolation model is available")
          .hasNoCause();
      assertThat(diagnostics)
          .noneMatch(message -> message.startsWith("proxy started port="));
      try (var children = Files.list(temporary)) {
        assertThat(children)
            .isEmpty();
      }
    } finally {
      System.setProperty("os.name", originalSystem);
    }
  }
}
