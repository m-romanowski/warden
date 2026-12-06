package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalControl;
import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

final class ManagedEmbeddedTerminal implements EmbeddedTerminalControl {
  private final Supplier<EmbeddedTerminalState> observation;
  private final Runnable continuation;
  private final BooleanSupplier alive;
  private boolean closed;

  ManagedEmbeddedTerminal(Supplier<EmbeddedTerminalState> observation, Runnable continuation, BooleanSupplier alive) {
    this.observation = observation;
    this.continuation = continuation;
    this.alive = alive;
  }

  @Override
  public synchronized EmbeddedTerminalState state() {
    try {
      if (!alive.getAsBoolean()) {
        return EmbeddedTerminalState.EXITED;
      }
      return closed ? EmbeddedTerminalState.UNAVAILABLE : observation.get();
    } catch (RuntimeException failure) {
      return EmbeddedTerminalState.UNAVAILABLE;
    }
  }

  @Override
  public synchronized void resume() {
    if (closed || !alive.getAsBoolean()) {
      throw new IllegalStateException("Embedded terminal session is closed or has exited");
    }
    continuation.run();
  }

  synchronized void beforeClose() {
    if (closed) {
      return;
    }
    closed = true;
    if (alive.getAsBoolean() && observation.get() == EmbeddedTerminalState.STOPPED) {
      continuation.run();
    }
  }
}
