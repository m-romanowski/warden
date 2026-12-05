package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import org.eclipse.jetty.util.SocketAddressResolver;

final class NowhereResolver {

  private static final int DISCARD_PORT = 9;

  private NowhereResolver() {
  }

  static SocketAddressResolver resolver() {
    return (host, port, context, promise) -> promise.succeeded(
        List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), DISCARD_PORT))
    );
  }
}
