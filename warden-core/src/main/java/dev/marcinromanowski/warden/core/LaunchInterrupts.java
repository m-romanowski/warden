package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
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

  static SandboxLaunchInterruptedException refused(String step, InterruptedException cause) {
    return new SandboxLaunchInterruptedException("The launching thread was interrupted " + step + ", so warden released what the"
        + " launch built and let no payload go", cause);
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
}
