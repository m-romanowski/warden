package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.Closeable;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.IntUnaryOperator;
import java.util.function.Supplier;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;

final class ProxyPortHold implements AutoCloseable {

  private static final int EPHEMERAL_PORT = 0;
  private static final int ATTEMPTS = 20;
  private static final InetAddress IPV6_LOOPBACK = InetAddress.ofLiteral("::1");
  private static final String IPV6_REFUSAL = "Cannot hold the proxy's port on ::1, because this JVM cannot open an IPv6 socket there, "
      + "as when it was started with java.net.preferIPv4Stack=true";
  private static final IntUnaryOperator EPHEMERAL_EVERY_ATTEMPT = attempt -> EPHEMERAL_PORT;

  private final List<ServerConnector> listening;
  private final List<SocketChannel> bound;
  private List<HeldAddress> addresses;
  private List<HeldAddress> wildcards;
  private List<HeldDescriptor> listenerCopy;
  private boolean adopted;

  private ProxyPortHold(List<ServerConnector> listening, ProxyPortHolds holds) {
    this.listening = List.copyOf(listening);
    this.bound = List.copyOf(holds.bound);
    this.addresses = List.copyOf(holds.addresses);
    this.wildcards = List.copyOf(holds.wildcards);
    this.listenerCopy = List.copyOf(holds.listenerCopy);
  }

  static ProxyPortHold open(Server server, InetAddress primary, HttpConnectionFactory factory, long idleTimeoutMillis) {
    return open(server, primary, factory, idleTimeoutMillis, ProxyPortHold::offLoopbackAddresses, WildcardHolds.forThisPlatform());
  }

  static ProxyPortHold open(
      Server server,
      InetAddress primary,
      HttpConnectionFactory factory,
      long idleTimeoutMillis,
      Supplier<List<InetAddress>> offLoopback,
      WildcardHolds wildcards
  ) {
    return open(server, primary, factory, idleTimeoutMillis, offLoopback, wildcards,
        new ProxyPortChoice(EPHEMERAL_EVERY_ATTEMPT, Set.of()));
  }

  static ProxyPortHold open(
      Server server,
      InetAddress primary,
      HttpConnectionFactory factory,
      long idleTimeoutMillis,
      Supplier<List<InetAddress>> offLoopback,
      WildcardHolds wildcards,
      ProxyPortChoice choice
  ) {
    refuseWithoutIpv6Loopback();
    return open(server, primary, new PortHoldTargets(otherLoopbackAddresses(primary), offLoopback.get(), wildcards), factory,
        idleTimeoutMillis, choice);
  }

  static ProxyPortHold open(
      Server server,
      InetAddress primary,
      List<InetAddress> otherLoopback,
      List<InetAddress> offLoopback,
      HttpConnectionFactory factory,
      long idleTimeoutMillis,
      IntUnaryOperator portForAttempt
  ) {
    return open(server, primary, new PortHoldTargets(otherLoopback, offLoopback, WildcardHolds.forThisPlatform()), factory,
        idleTimeoutMillis, portForAttempt);
  }

  static ProxyPortHold open(
      Server server,
      InetAddress primary,
      PortHoldTargets targets,
      HttpConnectionFactory factory,
      long idleTimeoutMillis,
      IntUnaryOperator portForAttempt
  ) {
    return open(server, primary, targets, factory, idleTimeoutMillis, new ProxyPortChoice(portForAttempt, Set.of()));
  }

  static ProxyPortHold open(
      Server server,
      InetAddress primary,
      PortHoldTargets targets,
      HttpConnectionFactory factory,
      long idleTimeoutMillis,
      ProxyPortChoice choice
  ) {
    List<ServerConnector> skipped = new ArrayList<>();
    try {
      return heldAvoiding(server, primary, targets, factory, idleTimeoutMillis, choice, skipped);
    } finally {
      skipped.forEach(ServerConnector::close);
    }
  }

  private static ProxyPortHold heldAvoiding(
      Server server,
      InetAddress primary,
      PortHoldTargets targets,
      HttpConnectionFactory factory,
      long idleTimeoutMillis,
      ProxyPortChoice choice,
      List<ServerConnector> skipped
  ) {
    targets.wildcards()
        .link();
    String lastTaken = "";
    WildcardHolds through = targets.wildcards();
    for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
      ProxyPortHolds holds = new ProxyPortHolds();
      ServerConnector listening = listeningOn(server, primary, choice.portForAttempt()
          .applyAsInt(attempt), factory, idleTimeoutMillis);
      int port = listening.getLocalPort();
      if (choice.avoided()
          .contains(port)) {
        skipped.add(listening);
        lastTaken = primary.getHostAddress() + ", where port " + port + " belongs to a session whose end is unconfirmed";
        continue;
      }
      InetAddress trying = primary;
      try {
        for (InetAddress other : targets.otherLoopback()) {
          trying = other;
          if (through.holdsEveryAddress()) {
            holds.addresses.add(through.holdAddress(other, port));
          } else {
            holds.bound.add(heldWithoutListening(other, port));
          }
        }
        for (InetAddress other : targets.offLoopback()) {
          trying = other;
          heldOffLoopback(through, other, port, holds);
        }
        for (InetAddress wildcard : through.addresses()) {
          trying = wildcard;
          holds.wildcards.add(through.hold(wildcard, port));
        }
        if (through.holdsEveryAddress()) {
          holds.listenerCopy.add(through.copyOfListener(primary, port));
        }
        return new ProxyPortHold(List.of(listening), holds);
      } catch (IOException taken) {
        lastTaken = trying.getHostAddress();
        releaseAll(listening, holds);
      } catch (RuntimeException refused) {
        releaseAll(listening, holds);
        throw refused;
      }
    }
    String reason = "Found no port free on every local address in " + ATTEMPTS + " attempts, the last one taken on " + lastTaken;
    throw new SandboxEstablishmentException(reason);
  }

  static List<InetAddress> otherLoopbackAddresses(InetAddress primary) {
    List<InetAddress> otherLoopback = new ArrayList<>(addresses(true));
    otherLoopback.remove(primary);
    return otherLoopback;
  }

  static List<InetAddress> offLoopbackAddresses() {
    return addresses(false);
  }

  private static void refuseWithoutIpv6Loopback() {
    try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.INET6)) {
      probe.bind(new InetSocketAddress(IPV6_LOOPBACK, EPHEMERAL_PORT));
    } catch (IOException | UnsupportedOperationException unopenable) {
      throw new SandboxEstablishmentException(IPV6_REFUSAL, unopenable);
    }
  }

  List<ServerConnector> listening() {
    return listening;
  }

  synchronized int held() {
    return bound.size() + addresses.size() + wildcards.size() + listenerCopy.size();
  }

  List<SocketChannel> heldChannels() {
    return bound;
  }

  synchronized SessionHolds adopt() {
    if (adopted) {
      throw new IllegalStateException("The proxy's port holds were already adopted by a session");
    }
    if (!bound.isEmpty()) {
      throw new IllegalStateException("The proxy's port holds include JDK channels, which a session cannot adopt");
    }
    adopted = true;
    final SessionHolds holds = new SessionHolds(addresses, wildcards, listenerCopy);
    addresses = List.of();
    wildcards = List.of();
    listenerCopy = List.of();
    return holds;
  }

  @Override
  public synchronized void close() {
    closeAll(bound);
    closeAll(addresses);
    closeAll(wildcards);
    closeAll(listenerCopy);
  }

  static List<InetAddress> addresses(boolean loopback) {
    try {
      List<InetAddress> addresses = new ArrayList<>();
      for (NetworkInterface each : NetworkInterface.networkInterfaces()
          .toList()) {
        if (each.isUp() && each.isLoopback() == loopback) {
          addresses.addAll(each.inetAddresses()
              .toList());
        }
      }
      return addresses;
    } catch (SocketException unreadable) {
      throw new SandboxEstablishmentException("Cannot list the local addresses the proxy holds its port on", unreadable);
    }
  }

  private static ServerConnector listeningOn(
      Server server,
      InetAddress primary,
      int port,
      HttpConnectionFactory factory,
      long idleTimeoutMillis
  ) {
    try {
      return opened(server, primary, port, factory, idleTimeoutMillis);
    } catch (IOException unbindable) {
      String given = primary.getHostAddress();
      throw new SandboxEstablishmentException("Cannot listen on " + given + ", the loopback address the proxy was given", unbindable);
    }
  }

  private static SocketChannel heldWithoutListening(InetAddress address, int port) throws IOException {
    SocketChannel channel = SocketChannel.open(family(address));
    try {
      channel.setOption(StandardSocketOptions.SO_REUSEADDR, false);
      if (channel.supportedOptions()
          .contains(StandardSocketOptions.SO_REUSEPORT)) {
        channel.setOption(StandardSocketOptions.SO_REUSEPORT, false);
      }
      channel.bind(new InetSocketAddress(address, port));
      return channel;
    } catch (IOException taken) {
      channel.close();
      throw taken;
    }
  }

  private static void heldOffLoopback(WildcardHolds through, InetAddress address, int port, ProxyPortHolds holds) throws IOException {
    try {
      if (through.holdsEveryAddress()) {
        holds.addresses.add(through.holdAddress(address, port));
      } else {
        holds.bound.add(heldWithoutListening(address, port));
      }
    } catch (IOException taken) {
      if (bindsAtAll(address)) {
        throw taken;
      }
    }
  }

  private static boolean bindsAtAll(InetAddress address) {
    try (SocketChannel probe = SocketChannel.open(family(address))) {
      probe.bind(new InetSocketAddress(address, EPHEMERAL_PORT));
      return true;
    } catch (IOException unbindable) {
      return false;
    }
  }

  private static StandardProtocolFamily family(InetAddress address) {
    return address instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
  }

  private static ServerConnector opened(
      Server server,
      InetAddress address,
      int port,
      HttpConnectionFactory factory,
      long idleTimeoutMillis
  ) throws IOException {
    ServerConnector connector = new ServerConnector(server, SandboxProxyServer.ACCEPTORS, SandboxProxyServer.SELECTORS, factory);
    connector.setHost(address.getHostAddress());
    connector.setPort(port);
    connector.setIdleTimeout(idleTimeoutMillis);
    connector.open();
    return connector;
  }

  private static void releaseAll(ServerConnector listening, ProxyPortHolds holds) {
    closeAll(holds.listenerCopy);
    listening.close();
    closeAll(holds.bound);
    closeAll(holds.addresses);
    closeAll(holds.wildcards);
  }

  private static void closeAll(List<? extends Closeable> held) {
    for (Closeable each : held) {
      try {
        each.close();
      } catch (IOException ignored) {
        continue;
      }
    }
  }
}
