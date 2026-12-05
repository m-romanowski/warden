package dev.marcinromanowski.warden.core;

record OwnAddressSources(RouteLookup routes, InterfaceAddresses interfaces, UdpSourceProbe udpSources) {

  OwnAddressSources {
    Preconditions.nonNull(routes, "routes");
    Preconditions.nonNull(interfaces, "interfaces");
    Preconditions.nonNull(udpSources, "udpSources");
  }

  static OwnAddressSources ofThisMachine() {
    return new OwnAddressSources(new NetlinkRouteLookup(), new SystemInterfaceAddresses(), new SystemUdpSourceProbe());
  }
}
