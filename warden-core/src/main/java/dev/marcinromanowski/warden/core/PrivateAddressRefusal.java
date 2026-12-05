package dev.marcinromanowski.warden.core;

import java.io.Serial;
import java.net.InetAddress;
import java.util.Optional;

final class PrivateAddressRefusal extends SecurityException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final transient InetAddress address;

  PrivateAddressRefusal(String host, InetAddress address) {
    super("Sandbox proxy target " + host + " resolved to a private/loopback/link-local address ("
        + address.getHostAddress() + "), refusing to connect");
    this.address = address;
  }

  String addressText() {
    return address.getHostAddress();
  }

  static Optional<PrivateAddressRefusal> in(Throwable failure) {
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof PrivateAddressRefusal refusal) {
        return Optional.of(refusal);
      }
    }
    return Optional.empty();
  }
}
