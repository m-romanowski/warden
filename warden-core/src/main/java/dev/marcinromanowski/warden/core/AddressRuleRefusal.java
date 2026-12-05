package dev.marcinromanowski.warden.core;

import java.io.Serial;
import java.net.InetAddress;
import java.util.Optional;

final class AddressRuleRefusal extends RuntimeException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final transient InetAddress address;

  AddressRuleRefusal(InetAddress address) {
    super("an address rule denies " + address.getHostAddress());
    this.address = address;
  }

  String addressText() {
    return address.getHostAddress();
  }

  static Optional<AddressRuleRefusal> in(Throwable failure) {
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof AddressRuleRefusal refusal) {
        return Optional.of(refusal);
      }
    }
    return Optional.empty();
  }
}
