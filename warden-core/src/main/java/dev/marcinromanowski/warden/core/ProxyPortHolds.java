package dev.marcinromanowski.warden.core;

import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.List;

final class ProxyPortHolds {

  final List<SocketChannel> bound = new ArrayList<>();
  final List<HeldAddress> addresses = new ArrayList<>();
  final List<HeldAddress> wildcards = new ArrayList<>();
  final List<HeldDescriptor> listenerCopy = new ArrayList<>();
}
