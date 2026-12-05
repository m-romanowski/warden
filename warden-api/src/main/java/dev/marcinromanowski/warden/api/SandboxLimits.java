package dev.marcinromanowski.warden.api;

/**
 * How much of the host one sandbox session's network proxy may hold.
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
 */
public record SandboxLimits(int proxyConnections, int proxyThreads) {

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

  /** Validates that the connection bound and the pool size are within their ranges. */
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
  }

  /** Bounds the session's connections and keeps the default pool size. */
  public SandboxLimits(int proxyConnections) {
    this(proxyConnections, DEFAULT_PROXY_THREADS);
  }

  /** The limits every launch uses unless the caller overrides them. */
  public static SandboxLimits defaults() {
    return new SandboxLimits(DEFAULT_PROXY_CONNECTIONS, DEFAULT_PROXY_THREADS);
  }

  /** Returns a copy with the proxy connection bound replaced. */
  public SandboxLimits withProxyConnections(int connections) {
    return new SandboxLimits(connections, proxyThreads);
  }

  /** Returns a copy with the proxy's pool size replaced. */
  public SandboxLimits withProxyThreads(int threads) {
    return new SandboxLimits(proxyConnections, threads);
  }
}
