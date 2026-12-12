package dev.marcinromanowski.warden.core;

import java.net.InetAddress;

interface HoldSocketBinding {

  int open(boolean ipv6);

  int set(int descriptor, HoldSocketOption option, boolean on);

  int read(int descriptor, HoldSocketOption option);

  int bindWildcard(int descriptor, boolean ipv6, int port);

  int bindAddress(int descriptor, InetAddress address, int port);

  int duplicate(int descriptor);

  int fileType(int descriptor);

  DescriptorListing listDescriptors(long pid, int capacity);

  SocketAnswer socketOf(long pid, int descriptor);

  int close(int descriptor);
}
