package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

final class CarriedDiagnostics implements Consumer<String> {

  private final Consumer<String> diagnostics;
  private Throwable failure;

  CarriedDiagnostics(Consumer<String> diagnostics) {
    this.diagnostics = diagnostics;
  }

  @Override
  public void accept(String message) {
    try {
      diagnostics.accept(message);
    } catch (Throwable reportFailure) {
      failure = LaunchCleanup.carried(failure, reportFailure);
    }
  }

  Throwable failure() {
    return failure;
  }
}
