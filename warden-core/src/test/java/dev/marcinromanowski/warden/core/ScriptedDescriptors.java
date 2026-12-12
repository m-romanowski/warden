package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.IntUnaryOperator;

final class ScriptedDescriptors implements HoldSocketBinding {

  final List<String> calls = new ArrayList<>();
  final List<ListedDescriptor> listed = new ArrayList<>();
  final Map<Integer, Deque<SocketAnswer>> sockets = new HashMap<>();
  final Deque<Integer> listingsFull = new ArrayDeque<>();
  int nextCopy = 100;
  IntUnaryOperator fileTypes = descriptor -> ListenerDiscovery.SOCKET_FILE;
  IntUnaryOperator closes = descriptor -> 0;

  static SocketFacts listener(int versions, byte[] local, int port, long socket) {
    return new SocketFacts(ListenerDiscovery.TCP_KIND, ListenerDiscovery.ACCEPTING, versions, local, port, socket);
  }

  static byte[] ipv4(InetAddress address) {
    byte[] local = new byte[16];
    System.arraycopy(address.getAddress(), 0, local, 12, 4);
    return local;
  }

  static byte[] mapped(InetAddress address) {
    byte[] local = ipv4(address);
    local[10] = (byte) 0xff;
    local[11] = (byte) 0xff;
    return local;
  }

  ScriptedDescriptors socket(int descriptor, SocketAnswer... answers) {
    listed.add(new ListedDescriptor(descriptor, ListenerDiscovery.SOCKET_DESCRIPTOR));
    sockets.put(descriptor, new ArrayDeque<>(List.of(answers)));
    return this;
  }

  ScriptedDescriptors copyAnswers(int copy, SocketAnswer... answers) {
    sockets.put(copy, new ArrayDeque<>(List.of(answers)));
    return this;
  }

  @Override
  public DescriptorListing listDescriptors(long pid, int capacity) {
    calls.add("list " + capacity);
    int bytes = listed.size() * ListenerDiscovery.ENTRY_BYTES;
    if (capacity == 0) {
      return new DescriptorListing(bytes, List.of());
    }
    if (!listingsFull.isEmpty()) {
      listingsFull.pop();
      return new DescriptorListing(capacity * ListenerDiscovery.ENTRY_BYTES, List.of());
    }
    return new DescriptorListing(bytes, listed);
  }

  @Override
  public SocketAnswer socketOf(long pid, int descriptor) {
    calls.add("socket " + descriptor);
    Deque<SocketAnswer> answers = sockets.get(descriptor);
    return answers.size() > 1 ? answers.pop() : answers.peek();
  }

  @Override
  public int duplicate(int descriptor) {
    calls.add("dup " + descriptor);
    return nextCopy++;
  }

  @Override
  public int fileType(int descriptor) {
    calls.add("fstat " + descriptor);
    return fileTypes.applyAsInt(descriptor);
  }

  @Override
  public int close(int descriptor) {
    calls.add("close " + descriptor);
    return closes.applyAsInt(descriptor);
  }

  @Override
  public int open(boolean ipv6) {
    throw new UnsupportedOperationException("no hold is opened here");
  }

  @Override
  public int set(int descriptor, HoldSocketOption option, boolean on) {
    throw new UnsupportedOperationException("no hold is opened here");
  }

  @Override
  public int read(int descriptor, HoldSocketOption option) {
    throw new UnsupportedOperationException("no hold is opened here");
  }

  @Override
  public int bindWildcard(int descriptor, boolean ipv6, int port) {
    throw new UnsupportedOperationException("no hold is opened here");
  }

  @Override
  public int bindAddress(int descriptor, InetAddress address, int port) {
    throw new UnsupportedOperationException("no hold is opened here");
  }
}
