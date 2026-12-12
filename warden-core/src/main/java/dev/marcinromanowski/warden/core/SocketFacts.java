package dev.marcinromanowski.warden.core;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Arrays;

record SocketFacts(int kind, int options, int versions, byte[] localAddress, int localPort, long socket) {

  private static final byte[] MAPPED_PREFIX = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff};

  SocketFacts {
    localAddress = localAddress.clone();
  }

  boolean listensAt(InetAddress primary, int port) {
    if (kind != ListenerDiscovery.TCP_KIND || (options & ListenerDiscovery.ACCEPTING) == 0 || localPort != port) {
      return false;
    }
    byte[] wanted = primary.getAddress();
    if (primary instanceof Inet4Address) {
      return (versions & ListenerDiscovery.IPV4_FLAG) != 0 && Arrays.equals(localAddress, 12, 16, wanted, 0, 4)
          || (versions & ListenerDiscovery.IPV6_FLAG) != 0 && Arrays.equals(localAddress, 0, 12, MAPPED_PREFIX, 0, 12)
          && Arrays.equals(localAddress, 12, 16, wanted, 0, 4);
    }
    return (versions & ListenerDiscovery.IPV6_FLAG) != 0 && Arrays.equals(localAddress, wanted);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof SocketFacts that && kind == that.kind && options == that.options && versions == that.versions
        && Arrays.equals(localAddress, that.localAddress) && localPort == that.localPort && socket == that.socket;
  }

  @Override
  public int hashCode() {
    return 31 * Arrays.hashCode(localAddress) + Long.hashCode(socket);
  }

  @Override
  public String toString() {
    return "SocketFacts[kind=" + kind + ", options=" + options + ", versions=" + versions + ", localPort=" + localPort + "]";
  }
}
