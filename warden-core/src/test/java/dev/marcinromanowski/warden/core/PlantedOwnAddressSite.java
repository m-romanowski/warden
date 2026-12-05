package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

final class PlantedOwnAddressSite {

  private PlantedOwnAddressSite() {
  }

  static OwnAddressSources sourcesOfItsOwn() {
    return new OwnAddressSources((destination, port) -> new RouteFound(RouteType.UNICAST), List::of,
        (destination, port) -> Optional.of(destination));
  }

  static PlantedSourcesFactory sourcesByConstructorReference() {
    return OwnAddressSources::new;
  }

  static OwnAddressSources sourcesBuildingTheRealLookupButPassingAnother() {
    List<RouteLookup> both = List.of(new NetlinkRouteLookup(), (destination, port) -> new RouteFound(RouteType.UNICAST));
    return new OwnAddressSources(both.get(1), new SystemInterfaceAddresses(), new SystemUdpSourceProbe());
  }

  static OwnAddressSources withUdpSources(OwnAddressSources sources, UdpSourceProbe udpSources) {
    return new OwnAddressSources(sources.routes(), sources.interfaces(), udpSources);
  }

  static SandboxSocketAddressResolver resolverWithSourcesNotFromTheFactory() {
    return new SandboxSocketAddressResolver(InetAddress::getAllByName, NoOwnAddresses.sources());
  }

  static OwnAddressCheck checkBuiltOutsideTheResolver() {
    return new OwnAddressCheck(OwnAddressSources.ofThisMachine());
  }
}
