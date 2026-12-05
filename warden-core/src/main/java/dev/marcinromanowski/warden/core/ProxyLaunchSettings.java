package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.function.Supplier;

record ProxyLaunchSettings(InetAddress loopback, ProxyBudgetLedger ledger, Supplier<List<InetAddress>> offLoopback) {

  ProxyLaunchSettings {
    Preconditions.nonNull(loopback, "loopback");
    Preconditions.nonNull(ledger, "ledger");
    Preconditions.nonNull(offLoopback, "offLoopback");
  }

  static ProxyLaunchSettings ofThisMachine() {
    return new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), ProxyPortHold::offLoopbackAddresses);
  }
}
