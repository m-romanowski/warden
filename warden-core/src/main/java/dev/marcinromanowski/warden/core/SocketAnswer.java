package dev.marcinromanowski.warden.core;

import java.util.Optional;

record SocketAnswer(int errno, Optional<SocketFacts> facts) {

  static SocketAnswer failed(int errno) {
    return new SocketAnswer(errno, Optional.empty());
  }

  static SocketAnswer of(SocketFacts facts) {
    return new SocketAnswer(0, Optional.of(facts));
  }
}
