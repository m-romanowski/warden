package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;

final class PlantedResolverSite {

  private PlantedResolverSite() {
  }

  static ProxyLaunchSettings settingsGivingTheirOwnResolver() {
    return new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), List::of,
        NowhereResolver.resolver());
  }

  static ProxyLaunchSettings canonicalSettingsGivingTheirOwnResolver() {
    return new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), List::of, WildcardHolds.none(),
        NowhereResolver.resolver());
  }

  static PlantedSettingsFactory settingsByConstructorReference() {
    return ProxyLaunchSettings::new;
  }

  static ProxyLaunchSettings settingsBuildingTheDefaultButPassingAnother() {
    List<ReportingResolver> both = List.of(new SandboxSocketAddressResolver(), NowhereResolver.resolver());
    return new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), List::of, both.get(1));
  }

  static ProxyLaunchSettings withResolver(ProxyLaunchSettings settings, ReportingResolver resolver) {
    return new ProxyLaunchSettings(settings.loopback(), settings.ledger(), settings.offLoopback(), settings.wildcards(), resolver);
  }
}
