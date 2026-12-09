package dev.marcinromanowski.warden.api;

import java.io.IOException;

/**
 * Starts the prepared sandbox command on an embedder-owned PTY, for example with pty4j's PtyProcessBuilder. Return that process
 * with its native PID through pid(), toHandle() is not required, retain its streams and deliver window-size changes through the
 * PTY backend. Stop/continue uses {@link SandboxedProcess#embeddedTerminalControl()}. The callback runs once during launch and
 * must return promptly. On Linux it runs on a warden thread that lives as long as the JVM. On macOS it runs on the thread that
 * called launch, so that thread's interrupt and thread-locals reach it. On Linux the session ends with the JVM only when the
 * process that forks the command does: fork on the callback's thread inside this JVM, or from a helper process that ends with the JVM.
 * Otherwise a JVM killed with SIGKILL leaves the session running, still confined, until that helper ends.
 */
@FunctionalInterface
public interface EmbeddedTerminalStarter {
  /** Starts the exact prepared command, environment and directory on the PTY. */
  Process start(EmbeddedTerminalLaunch launch) throws IOException;
}
