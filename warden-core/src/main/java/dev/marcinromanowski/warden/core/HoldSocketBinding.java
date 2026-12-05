package dev.marcinromanowski.warden.core;

interface HoldSocketBinding {

  int open(boolean ipv6);

  int set(int descriptor, HoldSocketOption option, boolean on);

  int read(int descriptor, HoldSocketOption option);

  int bindWildcard(int descriptor, boolean ipv6, int port);

  int close(int descriptor);
}
