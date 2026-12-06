package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;

final class SandboxProcessIo {
  private SandboxProcessIo() {}

  static void configure(ProcessBuilder builder, SandboxLaunchRequest request) {
    if (request.terminalMode() == TerminalMode.NONE) {
      builder.redirectErrorStream(true)
          .redirectOutput(request.logFile());
    } else if (request.terminalMode() == TerminalMode.INHERIT) {
      builder.inheritIO();
    }
  }

  static Process start(ProcessBuilder builder, SandboxLaunchRequest request, MacOsMonitorStarter fallback) throws IOException {
    if (request.terminalMode() == TerminalMode.EMBEDDED) {
      return new TerminalBackendProcess(request.embeddedTerminalStarter()
          .orElseThrow()
          .start(
              new EmbeddedTerminalLaunch(builder.command(), builder.environment(), builder.directory())));
    }
    return fallback.start(builder);
  }
}
