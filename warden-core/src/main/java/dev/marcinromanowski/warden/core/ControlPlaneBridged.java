package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;

record ControlPlaneBridged(SocketChannel channel, ByteBuffer firstBytes, ControlPlanePermit permit) {

  void release() {
    ControlPlaneExchange.closeQuietly(channel);
    permit.giveBack();
  }
}
