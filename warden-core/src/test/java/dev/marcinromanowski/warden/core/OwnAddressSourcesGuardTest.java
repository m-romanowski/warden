package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class OwnAddressSourcesGuardTest {

  private static final String CORE = "dev/marcinromanowski/warden/core/";
  private static final String PLANTED = CORE + "PlantedOwnAddressSite.";
  private static final String SOURCES = "L" + CORE + "OwnAddressSources;";
  private static final String SOURCES_INIT = " -> " + CORE + "OwnAddressSources(L" + CORE + "RouteLookup;L" + CORE
      + "InterfaceAddresses;L" + CORE + "UdpSourceProbe;)V";

  @Test
  void everyMainConstructionUsesTheRealSourcesThroughTheirFactory() {
    OwnAddressSourcesScan scan = OwnAddressSourcesGuard.scan(ProxyLaunchSettingsResolverGuard.classesOf(OwnAddressSources.class));

    assertThat(scan.read())
        .containsExactlyInAnyOrder(OwnAddressSourcesGuard.SOURCES, OwnAddressSourcesGuard.RESOLVER, OwnAddressSourcesGuard.CHECK);
    assertThat(scan.compliant())
        .containsExactlyInAnyOrder(
            CORE + "OwnAddressSources.ofThisMachine()" + SOURCES + SOURCES_INIT,
            CORE + "SandboxSocketAddressResolver.<init>(L" + CORE + "HostLookup;)V -> " + CORE + "SandboxSocketAddressResolver(L"
                + CORE + "HostLookup;" + SOURCES + ")V",
            CORE + "SandboxSocketAddressResolver.<init>(L" + CORE + "HostLookup;" + SOURCES + ")V -> " + CORE + "OwnAddressCheck("
                + SOURCES + ")V"
        );
    assertThat(scan.sites())
        .isEmpty();
  }

  @Test
  void findsEveryPlantedShapeOfaConstructionThatSkipsTheRealSources() {
    OwnAddressSourcesScan scan = OwnAddressSourcesGuard.scan(ProxyLaunchSettingsResolverGuard.classFileOf(PlantedOwnAddressSite.class));

    assertThat(scan.read())
        .isEmpty();
    assertThat(scan.sites())
        .containsExactlyInAnyOrder(
            CORE + "PlantedOwnAddressSite method handle " + CORE + "OwnAddressSources(L" + CORE + "RouteLookup;L" + CORE
                + "InterfaceAddresses;L" + CORE + "UdpSourceProbe;)V",
            PLANTED + "sourcesOfItsOwn()" + SOURCES + SOURCES_INIT,
            PLANTED + "sourcesBuildingTheRealLookupButPassingAnother()" + SOURCES + SOURCES_INIT,
            PLANTED + "withUdpSources(" + SOURCES + "L" + CORE + "UdpSourceProbe;)" + SOURCES + SOURCES_INIT,
            PLANTED + "resolverWithSourcesNotFromTheFactory()L" + CORE + "SandboxSocketAddressResolver; -> " + CORE
                + "SandboxSocketAddressResolver(L" + CORE + "HostLookup;" + SOURCES + ")V",
            PLANTED + "checkBuiltOutsideTheResolver()L" + CORE + "OwnAddressCheck; -> " + CORE + "OwnAddressCheck(" + SOURCES + ")V"
        );
  }
}
