package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.function.Supplier;

record ProxyLaunchSettings(
    InetAddress loopback,
    ProxyBudgetLedger ledger,
    Supplier<List<InetAddress>> offLoopback,
    WildcardHolds wildcards,
    ReportingResolver macOsUpstreamResolver
) {

  ProxyLaunchSettings {
    Preconditions.nonNull(loopback, "loopback");
    Preconditions.nonNull(ledger, "ledger");
    Preconditions.nonNull(offLoopback, "offLoopback");
    Preconditions.nonNull(wildcards, "wildcards");
    Preconditions.nonNull(macOsUpstreamResolver, "macOsUpstreamResolver");
  }

  ProxyLaunchSettings(InetAddress loopback, ProxyBudgetLedger ledger, Supplier<List<InetAddress>> offLoopback) {
    this(loopback, ledger, offLoopback, new SandboxSocketAddressResolver());
  }

  ProxyLaunchSettings(
      InetAddress loopback,
      ProxyBudgetLedger ledger,
      Supplier<List<InetAddress>> offLoopback,
      ReportingResolver macOsUpstreamResolver
  ) {
    this(loopback, ledger, offLoopback, WildcardHolds.forThisPlatform(), macOsUpstreamResolver);
  }

  static ProxyLaunchSettings ofThisMachine() {
    return new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), ProxyPortHold::offLoopbackAddresses);
  }
}
