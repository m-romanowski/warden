package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

final class SimultaneousOpens {

  static final String COMPLETED = "dial connected, pending connected";
  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final long CONNECT_MILLIS = 3_000;
  private static final int DIAL_SECONDS = 3;

  private SimultaneousOpens() {
  }

  static String hostOnlyControl(Path directory, SimultaneousOpenRoute route, boolean reuseAddress, boolean reusePort)
      throws IOException {
    try (SocketChannel held = SocketChannel.open(route.pendingFamily());
        SocketChannel pending = SocketChannel.open(route.pendingFamily())) {
      held.bind(new InetSocketAddress(route.held(), 0));
      InetSocketAddress heldAddress = (InetSocketAddress) held.getLocalAddress();
      return dialBesidePending(directory, route, heldAddress.getPort(), pending, reuseAddress, reusePort);
    }
  }

  static String unsandboxedClientAtTheProductsHold(Path directory, SimultaneousOpenRoute route, boolean reuseAddress,
      boolean reusePort) throws IOException {
    try (SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(route.productPrimary(), EVERY_HOST, Optional.empty(),
        "simultaneous", line -> Thread.onSpinWait(), NowhereResolver.resolver(), SandboxProxyServer.newServer());
        SocketChannel pending = SocketChannel.open(route.pendingFamily())) {
      return dialBesidePending(directory, route, proxy.port(), pending, reuseAddress, reusePort);
    }
  }

  static String dialFromBeside(Path directory, SimultaneousOpenRoute route, int port, int target, boolean reuseAddress,
      boolean reusePort) throws IOException {
    String dialled = ForeignSockets.dial(directory, port, route.beside(reuseAddress, reusePort), "inet6", route.besideTarget(),
        target, DIAL_SECONDS);
    return dialled.startsWith("DIAL ") ? dialled.substring("DIAL ".length()) : "no answer " + dialled;
  }

  static String finished(SocketChannel channel) throws IOException {
    try (Selector selector = Selector.open()) {
      SelectionKey key = channel.register(selector, SelectionKey.OP_CONNECT);
      int ready = selector.select(CONNECT_MILLIS);
      key.cancel();
      selector.selectNow();
      if (ready == 0) {
        return "pending";
      }
      try {
        return channel.finishConnect() ? "connected" : "pending";
      } catch (IOException failed) {
        return "failed " + failed.getMessage();
      }
    }
  }

  private static String dialBesidePending(Path directory, SimultaneousOpenRoute route, int heldPort, SocketChannel pending,
      boolean reuseAddress, boolean reusePort) throws IOException {
    pending.bind(new InetSocketAddress(route.held(), 0));
    InetSocketAddress pendingAddress = (InetSocketAddress) pending.getLocalAddress();
    pending.configureBlocking(false);
    pending.connect(new InetSocketAddress(route.held(), heldPort));
    String dialled = dialFromBeside(directory, route, heldPort, pendingAddress.getPort(), reuseAddress, reusePort);
    return "dial " + dialled + ", pending " + finished(pending);
  }
}
