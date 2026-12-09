package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import java.io.IOException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;

final class LaunchInterrupts {

  private LaunchInterrupts() {
  }

  static void refuseIfInterrupted(String step) {
    if (Thread.currentThread()
        .isInterrupted()) {
      throw refused(step, new InterruptedException("the launching thread was interrupted " + step));
    }
  }

  static void refuseIfInterruptedOnceThePayloadMayRun(String step) {
    if (Thread.currentThread()
        .isInterrupted()) {
      throw refusedOnceThePayloadMayRun(step, new InterruptedException("the launching thread was interrupted " + step));
    }
  }

  static SandboxLaunchInterruptedException refused(String step, InterruptedException cause) {
    return new SandboxLaunchInterruptedException("The launching thread was interrupted " + step + ", so warden released what the"
        + " launch built and let no payload go", cause);
  }

  static SandboxLaunchInterruptedException refusedOnceThePayloadMayRun(String step, InterruptedException cause) {
    return new SandboxLaunchInterruptedException("The launching thread was interrupted " + step + ", so warden stopped the payload"
        + " if it had started under its profile and released what the launch built", cause);
  }

  static void setAside(Runnable step) {
    setAside(() -> {
      step.run();
      return null;
    });
  }

  static <T> T setAside(Supplier<T> step) {
    boolean interrupted = Thread.interrupted();
    try {
      return step.get();
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  static <T> T apartFromInterrupts(UninterruptedIoStep<T> step) throws IOException {
    CompletableFuture<T> result = new CompletableFuture<>();
    Thread worker = Thread.ofPlatform()
        .name("warden-uninterrupted-io")
        .daemon()
        .start(() -> {
          try {
            result.complete(step.run());
          } catch (Throwable failure) {
            result.completeExceptionally(failure);
          }
        });
    boolean interrupted = false;
    while (worker.isAlive()) {
      try {
        worker.join();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    try {
      return result.join();
    } catch (CompletionException failed) {
      Throwable cause = failed.getCause();
      if (cause instanceof IOException io) {
        throw io;
      }
      if (cause instanceof RuntimeException runtime) {
        throw runtime;
      }
      throw (Error) cause;
    }
  }
}
