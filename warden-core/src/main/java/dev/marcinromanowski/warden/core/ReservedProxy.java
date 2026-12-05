package dev.marcinromanowski.warden.core;

record ReservedProxy(SandboxProxyServer server, ProxyReservation reservation) {

  ReservedProxy {
    Preconditions.nonNull(server, "server");
    Preconditions.nonNull(reservation, "reservation");
  }
}
