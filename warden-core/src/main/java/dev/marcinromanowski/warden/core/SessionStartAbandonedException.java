package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.Serial;
import java.util.Optional;
import java.util.concurrent.CompletionStage;
import java.util.function.Consumer;

final class SessionStartAbandonedException extends SandboxEstablishmentException implements AbandonedStart {

  @Serial
  private static final long serialVersionUID = 1L;

  private final transient CompletionStage<Optional<BackendExit>> startEnded;

  SessionStartAbandonedException(String message, CompletionStage<Optional<BackendExit>> startEnded) {
    super(message);
    this.startEnded = startEnded;
  }

  @Override
  public void afterTheStartEnds(Consumer<Optional<BackendExit>> then) {
    startEnded.thenAccept(then);
  }
}
