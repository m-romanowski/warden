package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.InetSocketAddress;

enum RefusedTarget {
  DENIED {
    @Override
    String authority(ProxyConnector connector, SandboxProxyServer proxy) {
      return "denied.example";
    }
  },
  HTTPS_FORWARD {
    @Override
    String head(ProxyConnector connector, SandboxProxyServer proxy) {
      return "POST https://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\n";
    }

    @Override
    String authority(ProxyConnector connector, SandboxProxyServer proxy) {
      return "allowed.example";
    }
  },
  OWN_ADDRESS {
    @Override
    String authority(ProxyConnector connector, SandboxProxyServer proxy) {
      if (connector == ProxyConnector.TCP) {
        return InetAddress.getLoopbackAddress()
            .getHostAddress() + ":" + proxy.port();
      }
      InetSocketAddress bridge = BwrapNetworkBridgeScript.egressAddress();
      return bridge.getAddress()
          .getHostAddress() + ":" + bridge.getPort();
    }
  };

  abstract String authority(ProxyConnector connector, SandboxProxyServer proxy);

  String head(ProxyConnector connector, SandboxProxyServer proxy) {
    String authority = authority(connector, proxy);
    return "POST http://" + authority + "/x HTTP/1.1\r\nHost: " + authority + "\r\n";
  }
}
