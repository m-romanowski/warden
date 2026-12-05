package dev.marcinromanowski.warden.core;

import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

final class SandboxSocketAddressResolver implements SocketAddressResolver {

  @Override
  public void resolve(String host, int port, Map<String, Object> context, Promise<List<InetSocketAddress>> promise) {
    try {
      InetAddress resolved = SandboxDnsResolution.resolveAndValidate(host);
      promise.succeeded(List.of(new InetSocketAddress(resolved, port)));
    } catch (UncheckedIOException | SecurityException e) {
      promise.failed(e);
    }
  }
}
