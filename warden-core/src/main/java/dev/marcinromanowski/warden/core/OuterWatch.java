package dev.marcinromanowski.warden.core;

import java.util.Optional;

record OuterWatch(ProcessView view, Optional<ManagedEmbeddedTerminal> terminal) {

  static OuterWatch of(ProcessView view) {
    return new OuterWatch(view, Optional.empty());
  }
}
