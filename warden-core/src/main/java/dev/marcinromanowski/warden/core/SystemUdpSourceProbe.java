package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.SocketAddress;
import java.net.SocketException;
import java.nio.channels.DatagramChannel;
import java.util.Optional;

final class SystemUdpSourceProbe implements UdpSourceProbe {

  private static final String NETWORK_UNREACHABLE = "Network is unreachable";

  @Override
  public Optional<InetAddress> sourceFor(InetAddress destination, int port) {
    return localAddressAfterConnect(destination, port)
        .map(local -> sourceIn(local, destination));
  }

  private static Optional<SocketAddress> localAddressAfterConnect(InetAddress destination, int port) {
    try (DatagramChannel probe = DatagramChannel.open()) {
      probe.connect(new InetSocketAddress(destination, port));
      return Optional.of(probe.getLocalAddress());
    } catch (NoRouteToHostException noRoute) {
      return Optional.empty();
    } catch (SocketException unreachable) {
      if (NETWORK_UNREACHABLE.equals(unreachable.getMessage())) {
        return Optional.empty();
      }
      throw probeFailed(destination, unreachable);
    } catch (IOException | RuntimeException unprobed) {
      throw probeFailed(destination, unprobed);
    }
  }

  private static InetAddress sourceIn(SocketAddress local, InetAddress destination) {
    if (local instanceof InetSocketAddress bound) {
      return bound.getAddress();
    }
    throw new AddressCheckFailure("udp-source-probe-failed", "the kernel named no source address for " + destination
        .getHostAddress());
  }

  private static AddressCheckFailure probeFailed(InetAddress destination, Exception unprobed) {
    return new AddressCheckFailure("udp-source-probe-failed", "the kernel picked no source address for " + destination
        .getHostAddress() + ": " + unprobed, unprobed);
  }
}
