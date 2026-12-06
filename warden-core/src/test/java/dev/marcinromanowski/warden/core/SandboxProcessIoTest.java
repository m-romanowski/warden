package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class SandboxProcessIoTest {
  @Test
  void inheritedStreamsUseThreeDescriptorsWithoutLogs() {
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .terminalMode(TerminalMode.INHERIT)
            .build();
    var builder = TestProcesses.builder(request.command());
    SandboxProcessIo.configure(builder, request);
    assertThat(builder.redirectInput())
        .isEqualTo(ProcessBuilder.Redirect.INHERIT);
    assertThat(builder.redirectOutput())
        .isEqualTo(ProcessBuilder.Redirect.INHERIT);
    assertThat(builder.redirectError())
        .isEqualTo(ProcessBuilder.Redirect.INHERIT);
    assertThat(builder.redirectErrorStream())
        .isFalse();
  }

  @Test
  void thePublicPtyBackendReceivesThePreparedCommandAndItsRefusalCannotFallBack() {
    IOException refusal = new IOException("PTY backend unavailable");
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .embeddedTerminal(launch -> {
          assertThat(launch.command())
              .containsExactly("prepared", "argument with spaces");
          assertThat(launch.environment())
              .containsEntry("WARDEN_SOCKET_DIR", "/sessions/ws-own");
          assertThat(launch.workingDirectory())
              .isEqualTo(Path.of("/work")
              .toFile());
          throw refusal;
        })
            .build();
    var builder = TestProcesses.builder(List.of("prepared", "argument with spaces"))
        .directory(Path.of("/work")
        .toFile());
    builder.environment()
        .put("WARDEN_SOCKET_DIR", "/sessions/ws-own");
    assertThatThrownBy(() -> SandboxProcessIo.start(builder, request, _ -> {
      throw new IllegalStateException("fallback");
    }))
        .isSameAs(refusal);
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void linuxRefusesAnEmbeddedLaunchWhoseShellFailsItsCheckBeforeCreatingPolicyOrStartingTheBackend(@TempDir Path root) {
    Path unreachable = Path.of("/not-started");
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(root)
        .embeddedTerminal(_ -> {
          throw new IllegalStateException("backend must not start");
        })
        .build();
    var tools = LinuxHostTools.builder()
        .sudo(unreachable.resolve("sudo"))
        .bwrap(unreachable.resolve("bwrap"))
        .socat(unreachable.resolve("socat"))
        .sleep(unreachable.resolve("sleep"))
        .shell(unreachable.resolve("bash"))
        .build();
    var launcher = new BwrapSandboxedProcessLauncher(tools, _ -> {}, new KernelBwrapLaunchHost(), HostToolFacts.ON_LINUX,
        () -> TestHostTools.ORDINARY_UID);
    assertThatThrownBy(() -> launcher.launch(request))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(unreachable.toString());
    assertThat(root)
        .isEmptyDirectory();
  }

  @Test
  void linuxRefusesInheritedJobControlBeforeResolvingToolsOrLoadingPolicy() {
    var request = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .terminalMode(TerminalMode.INHERIT)
            .build();
    var launcher = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost(), HostToolFacts.ON_LINUX,
        () -> {
          throw new IllegalStateException("tool check");
        });
    assertThatThrownBy(() -> launcher.launch(request))
        .hasMessageContaining("Linux INHERIT", "Ctrl-C");
  }
}
