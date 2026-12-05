package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.List;

@FunctionalInterface
interface PortListeners {

  List<PortListener> listeningOn(int port) throws IOException, InterruptedException;

  default List<Long> lastUsersOf(int port) throws IOException, InterruptedException {
    return List.of();
  }
}
