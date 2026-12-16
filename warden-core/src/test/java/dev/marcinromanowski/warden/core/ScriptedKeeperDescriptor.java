package dev.marcinromanowski.warden.core;

import java.net.InetAddress;

record ScriptedKeeperDescriptor(int type, long socket, int port, String path, InetAddress address) {

  static final InetAddress ANY = InetAddress.ofLiteral("0.0.0.0");
  static final InetAddress LINK_LOCAL_LOOPBACK = InetAddress.ofLiteral("fe80::1");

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
