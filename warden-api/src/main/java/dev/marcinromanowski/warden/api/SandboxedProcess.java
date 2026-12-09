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
   * Sends a kill to the process and its descendants and returns without waiting for them to end.
   * On Linux it kills the sandbox's pid-namespace init, whose end makes the kernel end every other
   * process of the namespace, and a process of the namespace can run until the kernel has ended it,
   * so it may still be running when this returns. {@link
   * #waitFor(Duration)} returns true once every one has ended. On macOS a double-forked child, and
   * any child of a direct process that exited before this call, has launchd as its parent, so the
   * kill does not reach it and {@link #waitFor(Duration)} returns true while it may still run.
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
   * Tears down the sandbox (proxy, generated profile, and any bridging processes) and the process itself, and on
   * macOS the session socket directory.
   *
   * <p>On Linux every call ends with a verdict on the sandbox's end, and throws {@link SandboxEndUnconfirmedException}
   * when the end cannot be confirmed: its pid-namespace init or the process itself did not end within the close's bound,
   * or processes carrying the session's label were found after it. The sandbox's processes may then still be running.
   * macOS does not throw it. Diagnostics lines produced while a close runs are delivered after its verdict, on a closing
   * thread, which may be another caller's for lines produced on other threads.
   *
   * <p>On macOS a close whose stop throws leaves the proxy, its holds and a bind guard running, on threads that never hold the JVM.
   */
  @Override
  void close();

}
