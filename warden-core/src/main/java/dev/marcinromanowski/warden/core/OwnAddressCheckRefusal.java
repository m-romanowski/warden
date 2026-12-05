package dev.marcinromanowski.warden.core;

import java.io.Serial;
import java.net.InetAddress;
import java.util.Optional;

final class OwnAddressCheckRefusal extends SecurityException {

  static final String OWN_ADDRESS = "own-address";
  static final String ON_LINK_ADDRESS = "on-link-address";

  @Serial
  private static final long serialVersionUID = 1L;

  private final String token;
  private final String refusedAddress;

  OwnAddressCheckRefusal(String host, InetAddress address, String token, String why) {
    super("Sandbox proxy target " + host + " resolved to " + address.getHostAddress() + ", which " + why + ", refusing to connect");
    this.token = token;
    this.refusedAddress = address.getHostAddress();
  }

  OwnAddressCheckRefusal(String host, InetAddress address, AddressCheckFailure failure) {
    super("Sandbox proxy target " + host + " resolved to " + address.getHostAddress() + ", which could not be checked against this"
        + " machine's own addresses: " + failure.getMessage() + ", refusing to connect", failure);
    this.token = failure.token();
    this.refusedAddress = address.getHostAddress();
  }

  OwnAddressCheckRefusal(String host, AddressCheckFailure failure) {
    super("Sandbox proxy target " + host + " could not be checked against this machine's own addresses: " + failure.getMessage()
        + ", refusing to connect", failure);
    this.token = failure.token();
    this.refusedAddress = "";
  }

  String reasonAndAddress() {
    return refusedAddress.isEmpty() ? token : token + " " + refusedAddress;
  }

  static Optional<OwnAddressCheckRefusal> in(Throwable failure) {
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof OwnAddressCheckRefusal refusal) {
        return Optional.of(refusal);
      }
    }
    return Optional.empty();
  }
}
