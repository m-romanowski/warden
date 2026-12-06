package dev.marcinromanowski.warden.core;

final class ResourceCleanup {

  private ResourceCleanup() {}

  static void runAll(Runnable... steps) {
    LaunchCleanup.runEach(keepingInterrupts(steps));
  }

  static void afterFailure(Throwable primary, Runnable... steps) {
    LaunchCleanup.releaseOnto(primary, keepingInterrupts(steps));
  }

  private static Runnable[] keepingInterrupts(Runnable... steps) {
    Runnable[] kept = new Runnable[steps.length];
    for (int index = 0; index < steps.length; index++) {
      Runnable step = steps[index];
      kept[index] = () -> {
        try {
          step.run();
        } catch (Throwable thrown) {
          if (interruptedFailure(thrown)) {
            Thread.currentThread()
                .interrupt();
          }
          throw thrown;
        }
      };
    }
    return kept;
  }

  private static boolean interruptedFailure(Throwable failure) {
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof InterruptedException) {
        return true;
      }
    }
    return false;
  }

}
