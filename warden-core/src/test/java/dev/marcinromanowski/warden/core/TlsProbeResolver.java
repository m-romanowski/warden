package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

final class TlsProbeResolver implements SocketAddressResolver {

  static final String NAME = "tls-probe.test";

  private final int port;

  TlsProbeResolver(int port) {
    this.port = port;
  }

  @Override
  public void resolve(String host, int requestedPort, Map<String, Object> context, Promise<List<InetSocketAddress>> promise) {
    if (!NAME.equals(host) || requestedPort != port) {
      promise.failed(new UnknownHostException("the TLS probe route names only " + NAME + ":" + port + ", not " + host + ":"
          + requestedPort));
      return;
    }
    promise.succeeded(List.of(new InetSocketAddress(ipv6Loopback(), port)));
  }

  private static InetAddress ipv6Loopback() {
    try {
      return InetAddress.getByAddress(new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    } catch (UnknownHostException unreachable) {
      throw new IllegalStateException(unreachable);
    }
  }
}
