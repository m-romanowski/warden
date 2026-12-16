package dev.marcinromanowski.warden.core;

import java.util.OptionalLong;

interface PortKeeperEvents {

  int add(MacOsPortKeeperToken token);

  void wake();

  OptionalLong next();

  void close();
}
