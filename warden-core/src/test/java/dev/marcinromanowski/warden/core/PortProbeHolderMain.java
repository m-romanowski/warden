package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

final class PortProbeHolderMain {

  static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  static final InetAddress IPV6_LOOPBACK = InetAddress.ofLiteral("::1");
  static final String SPECIFIC = "loopback/";
  static final String OTHER_LOOPBACK = "other-loopback/";
  static final String OFF_LOOPBACK = "off-loopback/";
  static final String WILDCARD = "wildcard/";
  static final String LISTENER_COPY = "listener-copy/";
  static final String OUTGOING = "outgoing/";
  static final String READY = "ready";
  private static final List<Object> KEPT = new CopyOnWriteArrayList<>();

  private PortProbeHolderMain() {}

  static Map<String, InetAddress> kinds() {
    Map<String, InetAddress> kinds = new LinkedHashMap<>();
    kinds.put(SPECIFIC + LOOPBACK.getHostAddress(), LOOPBACK);
    for (InetAddress other : ProxyPortHold.otherLoopbackAddresses(LOOPBACK)) {
      kinds.put(OTHER_LOOPBACK + other.getHostAddress(), other);
    }
    for (InetAddress off : ProxyPortHold.offLoopbackAddresses()) {
      kinds.put(OFF_LOOPBACK + off.getHostAddress(), off);
    }
    for (InetAddress wildcard : WildcardHolds.MAC_OS) {
      kinds.put(WILDCARD + wildcard.getHostAddress(), wildcard);
    }
    kinds.put(LISTENER_COPY + LOOPBACK.getHostAddress(), LOOPBACK);
    kinds.put(OUTGOING + LOOPBACK.getHostAddress(), LOOPBACK);
    return kinds;
  }

  public static void main(String[] args) throws IOException {
    Path protocol = Path.of(args[0]);
    int peer = Integer.parseInt(args[1]);
    FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();
    WildcardHolds holds = new WildcardHolds(WildcardHolds.MAC_OS, () -> binding, true);
    List<String> lines = new ArrayList<>();
    Map<String, InetAddress> kinds = kinds();
    for (Map.Entry<String, InetAddress> kind : kinds.entrySet()) {
      try {
        lines.add("hold " + kind.getKey() + " " + held(binding, holds, kind.getKey(), kind.getValue(), peer));
      } catch (IOException | RuntimeException failure) {
        lines.add("unheld " + kind.getKey() + " " + String.valueOf(failure)
            .replace('\n', ' '));
      }
    }
    lines.add(READY);
    Files.writeString(protocol, String.join("\n", lines) + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    System.in.transferTo(OutputStream.nullOutputStream());
  }

  private static int held(FfmHoldSocketBinding binding, WildcardHolds holds, String kind, InetAddress address, int peer)
      throws IOException {
    if (kind.startsWith(WILDCARD)) {
      HeldAddress hold = holds.hold(address, 0);
      KEPT.add(hold);
      return portOf(binding, hold.descriptor());
    }
    if (kind.startsWith(LISTENER_COPY)) {
      return listenerCopy(holds);
    }
    if (kind.startsWith(OUTGOING)) {
      return outgoing(peer);
    }
    HeldAddress hold = holds.holdAddress(address, 0);
    KEPT.add(hold);
    return portOf(binding, hold.descriptor());
  }

  private static int listenerCopy(WildcardHolds holds) throws IOException {
    int port;
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.INET)) {
      listener.bind(new InetSocketAddress(LOOPBACK, 0));
      InetSocketAddress local = (InetSocketAddress) listener.getLocalAddress();
      port = local.getPort();
      KEPT.add(holds.copyOfListener(LOOPBACK, port));
    }
    return port;
  }

  private static int outgoing(int peer) throws IOException {
    SocketChannel client = SocketChannel.open(StandardProtocolFamily.INET);
    KEPT.add(client);
    client.setOption(StandardSocketOptions.SO_REUSEADDR, false);
    client.bind(new InetSocketAddress(LOOPBACK, 0));
    client.connect(new InetSocketAddress(LOOPBACK, peer));
    InetSocketAddress local = (InetSocketAddress) client.getLocalAddress();
    return local.getPort();
  }

  private static int portOf(FfmHoldSocketBinding binding, int descriptor) {
    return binding.socketOf(ProcessHandle.current()
        .pid(), descriptor)
        .facts()
        .orElseThrow()
        .localPort();
  }
}
