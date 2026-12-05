package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.SandboxLimits;
import java.util.List;
import org.junit.jupiter.api.Test;

class ProxyLaunchSettingsResolverGuardTest {

  private static final String PLANTED = "dev/marcinromanowski/warden/core/PlantedResolverSite.";
  private static final String SETTINGS = "Ldev/marcinromanowski/warden/core/ProxyLaunchSettings;";

  @Test
  void noMainCodeBuildsLaunchSettingsWithaResolverOtherThanTheDefault() {
    ResolverGuardScan scan = ProxyLaunchSettingsResolverGuard.scan(ProxyLaunchSettingsResolverGuard.classesOf(ProxyLaunchSettings.class));

    assertThat(scan.readTheSettings())
        .isTrue();
    assertThat(scan.delegations())
        .containsExactly("dev/marcinromanowski/warden/core/ProxyLaunchSettings.<init>(Ljava/net/InetAddress;"
            + "Ldev/marcinromanowski/warden/core/ProxyBudgetLedger;Ljava/util/function/Supplier;"
            + "Ldev/marcinromanowski/warden/core/ReportingResolver;)V -> (Ljava/net/InetAddress;"
            + "Ldev/marcinromanowski/warden/core/ProxyBudgetLedger;Ljava/util/function/Supplier;"
            + "Ldev/marcinromanowski/warden/core/WildcardHolds;Ldev/marcinromanowski/warden/core/ReportingResolver;)V");
    assertThat(scan.sites())
        .isEmpty();
  }

  @Test
  void findsEveryPlantedShapeOfaSiteThatGivesItsOwnResolver() {
    ResolverGuardScan scan = ProxyLaunchSettingsResolverGuard.scan(ProxyLaunchSettingsResolverGuard.classFileOf(
        PlantedResolverSite.class));

    assertThat(scan.readTheSettings())
        .isFalse();
    assertThat(scan.sites())
        .containsExactlyInAnyOrder(
            "dev/marcinromanowski/warden/core/PlantedResolverSite method handle (Ljava/net/InetAddress;"
                + "Ldev/marcinromanowski/warden/core/ProxyBudgetLedger;Ljava/util/function/Supplier;"
                + "Ldev/marcinromanowski/warden/core/ReportingResolver;)V",
            PLANTED + "settingsGivingTheirOwnResolver()" + SETTINGS,
            PLANTED + "canonicalSettingsGivingTheirOwnResolver()" + SETTINGS,
            PLANTED + "settingsBuildingTheDefaultButPassingAnother()" + SETTINGS,
            PLANTED + "withResolver(" + SETTINGS + "Ldev/marcinromanowski/warden/core/ReportingResolver;)" + SETTINGS
        );
  }

  @Test
  void bothPublicConstructorsGiveTheLaunchTheDefaultResolver() {
    HostTools tools = TestHostTools.macOs();

    assertThat(new OsSandboxedProcessLauncher(tools).proxySettings()
        .macOsUpstreamResolver())
        .isInstanceOf(SandboxSocketAddressResolver.class);
    assertThat(new OsSandboxedProcessLauncher(tools, NoOp::ignore).proxySettings()
        .macOsUpstreamResolver())
        .isInstanceOf(SandboxSocketAddressResolver.class);
  }

  @Test
  void theAssemblyWithoutaResolverConnectsThroughTheDefault() {
    assertThat(SandboxProxyServer.assembly(SandboxLimits.defaults(), List::of)
        .upstreamResolver())
        .isInstanceOf(SandboxSocketAddressResolver.class);
  }
}
