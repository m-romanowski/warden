package dev.marcinromanowski.warden.core;

import java.util.OptionalLong;

final class TestReservations {

  private TestReservations() {
  }

  static ProxyReservation unbudgeted() {
    return new ProxyReservation(new ProxyBudgetLedger(() -> new HostCeilings(Long.MAX_VALUE, OptionalLong.empty())), 0, 0, 0);
  }

  static ReservedProxy unbudgeted(SandboxProxyServer proxy) {
    return new ReservedProxy(proxy, unbudgeted());
  }
}
