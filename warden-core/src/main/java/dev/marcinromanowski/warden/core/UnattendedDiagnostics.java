package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

final class UnattendedDiagnostics implements Consumer<String> {

  private final Consumer<String> diagnostics;

  UnattendedDiagnostics(Consumer<String> diagnostics) {
    this.diagnostics = diagnostics;
  }

  @Override
  public void accept(String message) {
    handToThread(() -> diagnostics.accept(message));
  }

  static void handToThread(Runnable step) {
    try {
      step.run();
    } catch (Throwable failure) {
      Thread thread = Thread.currentThread();
      try {
        thread.getUncaughtExceptionHandler()
            .uncaughtException(thread, failure);
      } catch (Throwable _) {
        return;
      }
    }
  }
}
