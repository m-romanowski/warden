package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

final class NoOwnAddresses {

  static final InetAddress ELSEWHERE = InetAddress.ofLiteral("192.0.2.254");

  private NoOwnAddresses() {
  }

  static OwnAddressSources sources() {
    return listing(List.of());
  }

  static OwnAddressSources listing(List<OwnInterfaceAddress> also) {
    List<OwnInterfaceAddress> listed = new ArrayList<>(List.of(new OwnInterfaceAddress("lo", InetAddress.ofLiteral("127.0.0.1"), 8)));
    listed.addAll(also);
    return new OwnAddressSources(
        (destination, port) -> new RouteFound(destination.isLoopbackAddress() ? RouteType.LOCAL : RouteType.UNICAST),
        () -> List.copyOf(listed), (destination, port) -> Optional.of(ELSEWHERE));
  }

  static OwnAddressCheck check() {
    return new OwnAddressCheck(sources());
  }
}
