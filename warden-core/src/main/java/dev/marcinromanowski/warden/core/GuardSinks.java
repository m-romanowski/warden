package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

record GuardSinks(Consumer<String> event, Consumer<String> repeating) {

  GuardSinks {
    Preconditions.nonNull(event, "event");
    Preconditions.nonNull(repeating, "repeating");
  }
}
