package dev.marcinromanowski.warden.core;

@FunctionalInterface
interface PlantedSourcesFactory {

  OwnAddressSources of(RouteLookup routes, InterfaceAddresses interfaces, UdpSourceProbe udpSources);
}
