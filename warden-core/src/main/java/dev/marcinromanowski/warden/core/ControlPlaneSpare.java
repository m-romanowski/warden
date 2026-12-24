package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;

record ControlPlaneSpare(SocketChannel channel, ByteBuffer firstBytes) {
}
