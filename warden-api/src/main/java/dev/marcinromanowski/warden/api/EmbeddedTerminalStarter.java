package dev.marcinromanowski.warden.api;

import java.io.IOException;

/**
 * Starts the prepared sandbox command on an embedder-owned PTY, for example with pty4j's
 * PtyProcessBuilder. Return that process, retain its streams and deliver window-size changes
 * through the PTY backend. Stop/continue uses {@link SandboxedProcess#embeddedTerminalControl()}.
 * The returned process must expose its native PID through pid();
 * toHandle() is not required. The callback runs once during launch and must return promptly.
 */
@FunctionalInterface
public interface EmbeddedTerminalStarter {
  /** Starts the exact prepared command, environment and directory on the PTY. */
  Process start(EmbeddedTerminalLaunch launch) throws IOException;
}
