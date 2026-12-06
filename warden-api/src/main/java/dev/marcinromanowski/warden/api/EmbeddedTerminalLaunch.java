package dev.marcinromanowski.warden.api;

import java.io.File;
import java.util.List;
import java.util.Map;

/**
 * The prepared sandbox command an embedder starts on its PTY. Execute the command and environment
 * as supplied. A null working directory means the JVM's working directory. On macOS the started
 * process must lead its own session and foreground process group, with terminal descriptors 0–2.
 * The embedder owns the PTY, its streams and resize delivery.
 *
 * @param command complete sandbox argv, including the launcher's monitor
 * @param environment complete child environment
 * @param workingDirectory child working directory, or null to inherit
 */
public record EmbeddedTerminalLaunch(List<String> command, Map<String, String> environment, File workingDirectory) {
  /** Copies the argv and environment before calling embedder code. */
  public EmbeddedTerminalLaunch {
    command = List.copyOf(Preconditions.nonNull(command, "command"));
    environment = Map.copyOf(Preconditions.nonNull(environment, "environment"));
  }
}
