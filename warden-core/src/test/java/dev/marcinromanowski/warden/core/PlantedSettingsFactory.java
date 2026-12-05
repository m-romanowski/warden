package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.function.Supplier;

@FunctionalInterface
interface PlantedSettingsFactory {

  ProxyLaunchSettings of(InetAddress loopback, ProxyBudgetLedger ledger, Supplier<List<InetAddress>> offLoopback,
      ReportingResolver resolver);
}
