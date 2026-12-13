package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import java.io.Serial;
import java.util.Optional;
import java.util.concurrent.CompletionStage;
import java.util.function.Consumer;

final class InterruptedSessionStart extends SandboxLaunchInterruptedException implements AbandonedStart {

  @Serial
  private static final long serialVersionUID = 1L;

  private final transient CompletionStage<Optional<BackendExit>> startEnded;

  InterruptedSessionStart(String message, InterruptedException cause, CompletionStage<Optional<BackendExit>> startEnded) {
    super(message, cause);
    this.startEnded = startEnded;
  }

  @Override
  public void afterTheStartEnds(Consumer<Optional<BackendExit>> then) {
    startEnded.thenAccept(then);
  }
}
