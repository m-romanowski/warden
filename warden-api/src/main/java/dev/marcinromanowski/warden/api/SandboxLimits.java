package dev.marcinromanowski.warden.api;

/**
 * How much of the host one sandbox session's network proxy and control-plane relay may hold.
 *
 * @param proxyConnections how many client connections the session's proxy serves at once, from 1
 *     to {@link #MAX_PROXY_CONNECTIONS}. Past it, the next 64 connections read a 503 at once and
 *     any further one is closed at accept. A launch reserves descriptors in proportion to it, so a
 *     lower value leaves room for more sessions in one JVM
 * @param proxyThreads the size of the one thread pool the session's proxy runs on, from
 *     {@link #MIN_PROXY_THREADS} to {@link #MAX_PROXY_THREADS}. Nine of its threads are held by the
 *     proxy's acceptor, selectors and reserved threads, and the rest run exchanges. A launch
 *     reserves this many threads plus the session's fixed share. On Linux, where the JVM-wide
 *     thread budget is not enforced, it is what bounds one session's threads
 * @param controlPlaneConnections on Linux, how many control-plane callers the session serves at once,
 *     from {@link #MIN_CONTROL_PLANE_CONNECTIONS} to {@link #MAX_CONTROL_PLANE_CONNECTIONS}. The next
 *     caller waits up to {@link SandboxTimeouts#controlPlanePairingWait()} for the payload to end one.
 *     Each holds two threads and two descriptors of the JVM, which a launch reserves whether or not it
 *     has a control plane, and two processes inside the sandbox. The payload gets this many
 *     connections as soon as it listens, open and idle until a caller comes. macOS does not read it,
 *     because a payload there listens on the host's loopback itself
 */
public record SandboxLimits(int proxyConnections, int proxyThreads, int controlPlaneConnections) {

  /** The connections a session's proxy serves unless overridden. */
  public static final int DEFAULT_PROXY_CONNECTIONS = 256;
  /** The most connections a session's proxy may be given. */
  public static final int MAX_PROXY_CONNECTIONS = 8_192;
  /** The threads a session's proxy runs on unless overridden. */
  public static final int DEFAULT_PROXY_THREADS = 32;
  /** The fewest threads a session's proxy may be given, which leaves seven for exchanges. */
  public static final int MIN_PROXY_THREADS = 16;
  /** The most threads a session's proxy may be given. */
  public static final int MAX_PROXY_THREADS = 256;
  /** The control-plane callers a session serves at once unless overridden. */
  public static final int DEFAULT_CONTROL_PLANE_CONNECTIONS = 4;
  /** The fewest control-plane callers a session may be given. */
  public static final int MIN_CONTROL_PLANE_CONNECTIONS = 1;
  /**
   * The most control-plane callers a session may be given. The relay's listeners queue this many
   * connections, so when a session starts every one of them can wait there for its caller.
   */
  public static final int MAX_CONTROL_PLANE_CONNECTIONS = 50;

  /** Validates that the connection bounds and the pool size are within their ranges. */
  public SandboxLimits {
    if (proxyConnections < 1 || proxyConnections > MAX_PROXY_CONNECTIONS) {
      throw new IllegalArgumentException(
          "proxyConnections must be from 1 to " + MAX_PROXY_CONNECTIONS + ", was " + proxyConnections
      );
    }
    if (proxyThreads < MIN_PROXY_THREADS || proxyThreads > MAX_PROXY_THREADS) {
      throw new IllegalArgumentException(
          "proxyThreads must be from " + MIN_PROXY_THREADS + " to " + MAX_PROXY_THREADS + ", was " + proxyThreads
      );
    }
    if (controlPlaneConnections < MIN_CONTROL_PLANE_CONNECTIONS || controlPlaneConnections > MAX_CONTROL_PLANE_CONNECTIONS) {
      throw new IllegalArgumentException(
          "controlPlaneConnections must be from " + MIN_CONTROL_PLANE_CONNECTIONS + " to " + MAX_CONTROL_PLANE_CONNECTIONS
              + ", was " + controlPlaneConnections
      );
    }
  }

  /** Bounds the session's proxy connections and keeps the other defaults. */
  public SandboxLimits(int proxyConnections) {
    this(proxyConnections, DEFAULT_PROXY_THREADS);
  }

  /** Bounds the session's proxy and keeps the default number of control-plane connections. */
  public SandboxLimits(int proxyConnections, int proxyThreads) {
    this(proxyConnections, proxyThreads, DEFAULT_CONTROL_PLANE_CONNECTIONS);
  }

  /** The limits every launch uses unless the caller overrides them. */
  public static SandboxLimits defaults() {
    return new SandboxLimits(DEFAULT_PROXY_CONNECTIONS);
  }

  /** Returns a copy with the proxy connection bound replaced. */
  public SandboxLimits withProxyConnections(int connections) {
    return new SandboxLimits(connections, proxyThreads, controlPlaneConnections);
  }

  /** Returns a copy with the proxy's pool size replaced. */
  public SandboxLimits withProxyThreads(int threads) {
    return new SandboxLimits(proxyConnections, threads, controlPlaneConnections);
  }

  /** Returns a copy with the number of control-plane callers served at once replaced. */
  public SandboxLimits withControlPlaneConnections(int connections) {
    return new SandboxLimits(proxyConnections, proxyThreads, connections);
  }
}
