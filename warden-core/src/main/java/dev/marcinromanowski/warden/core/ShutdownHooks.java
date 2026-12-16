package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

record ShutdownHooks(Consumer<Thread> add, Consumer<Thread> remove) {

  ShutdownHooks {
    Preconditions.nonNull(add, "add");
    Preconditions.nonNull(remove, "remove");
  }

  static ShutdownHooks ofTheRuntime() {
    Runtime runtime = Runtime.getRuntime();
    return new ShutdownHooks(runtime::addShutdownHook, runtime::removeShutdownHook);
  }
}
