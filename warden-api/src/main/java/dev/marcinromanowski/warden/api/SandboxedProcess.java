package dev.marcinromanowski.warden.api;

import java.net.URI;
import java.time.Duration;
import java.util.Optional;

/**
 * A launched, sandboxed process. Deliberately does not expose the raw {@code java.lang.Process}
 * it wraps - calling {@code Process.destroy()} directly would bypass the sandbox-specific
 * teardown {@link #close()} is responsible for. EMBEDDED exposes
 * {@link #embeddedTerminalControl()} for observed stop state and group continuation.
 * The embedder JVM continues running; NONE and INHERIT have no embedded control.
 */
public interface SandboxedProcess extends AutoCloseable {

  /**
   * Whether the process is still running. On Linux the sandbox has a pid namespace of its own, and
   * this stays true until that namespace's init has ended, which the kernel lets happen only once
   * every other process of the namespace has ended, so it can outlast the process itself.
   */
  boolean isAlive();

  /** The process's own operating-system process id. */
  long pid();

  /**
   * The process's exit code, once {@link #isAlive()} is false. Empty while it runs, and on macOS
   * after the loss of its session monitor's exit report.
   */
  Optional<Integer> exitCode();

  /**
   * Requests termination, allowing the process (and any descendants) a chance to shut down
   * cleanly. A request rather than a kill: a process that installs no handler for it, or declines
   * to act on it, keeps running. {@link #close()} is what bounds that grace, escalating to
   * {@link #destroyForcibly()} once it runs out.
   */
  void destroy();

  /**
   * Kills the process and every other process of the session. On Linux it kills the sandbox's pid-namespace init and
   * returns without waiting: the kernel then ends the rest, and {@link #waitFor(Duration)} returns true once every one has
   * ended. On macOS it also kills those that left the process tree, looks again until it finds none, and waits for that
   * within a bound. There {@link #waitFor(Duration)} follows the direct process alone, and a child that forks and exits
   * faster than one look can stay unseen.
   *
   * @throws SandboxEndUnconfirmedException on macOS, when processes of the session were left at the bound or could not be
   *     read. A later call looks again
   */
  void destroyForcibly();

  /**
   * Blocks until {@link #isAlive()} is false or the given timeout elapses, whichever comes first,
   * and returns whether it is false. When the calling thread is interrupted before that, it
   * returns false and keeps the interrupt status.
   */
  boolean waitFor(Duration timeout);

  /**
   * The URI a caller should use to reach this process's own control-plane endpoint, if the launch
   * request supplied a {@code controlPlaneHint}. May differ from that hint - see the launch
   * request builder for why.
   */
  Optional<URI> controlPlaneUri();

  default Optional<EmbeddedTerminalControl> embeddedTerminalControl() {
    return Optional.empty();
  }

  /**
   * Tears down the sandbox (proxy, generated profile and bridging processes), the process itself, and on macOS the session directory, then
   * delivers its lines, on the closing thread unless another call takes them. It never calls the starter's {@link Process}. An unconfirmed
   * end throws {@link SandboxEndUnconfirmedException}, a later call then kills and looks again and throws while anything is left, and
   * macOS keeps the proxy, its holds, the directory and its lock until then. On Linux an end that the init and the started process confirm
   * stands when {@code /proc} cannot be read, unless an earlier look had found processes left. A failed release after a confirmed end
   * throws {@link SandboxCleanupIncompleteException}, and a later call retries only the proxy on Linux and what is unfinished on macOS. A
   * stop that threw with the end confirmed is a line. A call from inside the close on its thread throws {@link IllegalStateException},
   * another thread's call waits, and one from the delivery repeats the verdict.
   */
  @Override
  void close();

}
