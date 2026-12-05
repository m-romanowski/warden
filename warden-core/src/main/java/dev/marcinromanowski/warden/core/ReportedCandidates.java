package dev.marcinromanowski.warden.core;

import java.net.InetSocketAddress;
import java.util.List;

record ReportedCandidates(String host, List<InetSocketAddress> sockets) {

  ReportedCandidates {
    sockets = List.copyOf(sockets);
  }
}
