package dev.marcinromanowski.warden.core;

import java.util.Optional;

final class InterruptRecord {

  private boolean seen;
  private InterruptedException firstCaught;

  void takeTheThreadsFlag() {
    if (Thread.interrupted()) {
      seen = true;
    }
  }

  void caught(InterruptedException interruption) {
    seen = true;
    if (firstCaught == null) {
      firstCaught = interruption;
    }
  }

  Optional<InterruptedException> firstCaught() {
    return Optional.ofNullable(firstCaught);
  }

  void restore() {
    if (seen) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
