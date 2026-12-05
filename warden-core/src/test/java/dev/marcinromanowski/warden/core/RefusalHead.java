package dev.marcinromanowski.warden.core;

enum RefusalHead {
  DENIED,
  HTTPS_FORWARD,
  OWN_ADDRESS,
  ADDRESS_RULE;

  String head(ProxyConnector connector, SandboxProxyServer proxy) {
    return switch (this) {
      case DENIED -> RefusedTarget.DENIED.head(connector, proxy);
      case HTTPS_FORWARD -> RefusedTarget.HTTPS_FORWARD.head(connector, proxy);
      case OWN_ADDRESS -> RefusedTarget.OWN_ADDRESS.head(connector, proxy);
      case ADDRESS_RULE -> "POST http://address-denied.example/x HTTP/1.1\r\nHost: address-denied.example\r\n";
    };
  }
}
