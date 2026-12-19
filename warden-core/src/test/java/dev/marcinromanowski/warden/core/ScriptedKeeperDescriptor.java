package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.NetworkInterface;

record ScriptedKeeperDescriptor(int type, long socket, int port, String path, InetAddress address) {

  static final InetAddress ANY = InetAddress.ofLiteral("0.0.0.0");
  static final InetAddress LINK_LOCAL_LOOPBACK = linkLocalLoopback();

  private static InetAddress linkLocalLoopback() {
    byte[] embedded = InetAddress.ofLiteral("fe80::1")
        .getAddress();
    try {
      embedded[3] = (byte) NetworkInterface.getByName(ControlPlaneMarker.LOOPBACK_INTERFACE)
          .getIndex();
      return InetAddress.getByAddress(embedded);
    } catch (IOException unnamed) {
      throw new UncheckedIOException(unnamed);
    }
  }

  static ScriptedKeeperDescriptor devNull() {
    return new ScriptedKeeperDescriptor(MacOsPortKeeper.VNODE, 0, 0, MacOsPortKeeper.DEV_NULL, ANY);
  }

  static ScriptedKeeperDescriptor socket(long socket, int port) {
    return socketAt(socket, ANY, port);
  }

  static ScriptedKeeperDescriptor socketAt(long socket, InetAddress address, int port) {
    return new ScriptedKeeperDescriptor(MacOsPortKeeper.SOCKET, socket, port, "", address);
  }
}
