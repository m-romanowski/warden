package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * Thrown on macOS by {@link SandboxedProcessLauncher#launch} when the control-plane port of a hinted launch is held, by
 * a session of this or another warden or by another program, or is the proxy or control-plane port of an abandoned
 * macOS session whose end this launch could not confirm. The refusal is immediate, with no wait for the port to be
 * given up. warden released what the launch had built and let no payload go. A launch hinted on another free port can
 * launch at once. When no hinted port could launch, for instance because a session record on the root cannot be read,
 * the launch throws a plain {@link SandboxEstablishmentException} instead.
 */
public final class SandboxControlPlanePortHeldException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  private static final long NONE = -1;

  private final int port;
  private final String holder;
  private final long holderPid;

  /** Creates the exception for the given port, the holder warden named, and the holder's pid (-1 when unknown). */
  public SandboxControlPlanePortHeldException(int port, String holder, long holderPid) {
    super(message(port, holder, holderPid));
    this.port = Preconditions.validPort(port, "port");
    this.holder = holder;
    this.holderPid = holderPid;
  }

  private static String message(int port, String holder, long holderPid) {
    Objects.requireNonNull(holder, "holder");
    if (holderPid < NONE) {
      throw new IllegalArgumentException("holderPid must be a pid, or -1 when the holder's pid is unknown");
    }
    return "the control-plane port " + port + " is still held by " + holder + (holderPid == NONE ? "" : " (pid " + holderPid + ")");
  }

  /** The control-plane port the launch asked for. */
  public int port() {
    return port;
  }

  /**
   * Who holds the port, as warden found it when it refused. This is best effort: the holder may have ended or changed
   * since, and when warden cannot tell who holds the port it says so.
   */
  public String holder() {
    return holder;
  }

  /** The pid of the holder, when warden knows it, as best effort as {@link #holder()}. */
  public OptionalLong holderPid() {
    return holderPid == NONE ? OptionalLong.empty() : OptionalLong.of(holderPid);
  }
}
