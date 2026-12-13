package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.function.LongSupplier;

final class ExitWait {

  private ExitWait() {
  }

  static ExitWaitOutcome blockUntilExited(BackendExit process, Duration limit, LongSupplier time, boolean throughInterrupts,
      InterruptRecord interrupts) {
    SampledClock clock = new SampledClock(time, limit);
    for (long left = limit.toNanos(); left > 0; left = limit.toNanos() - clock.sample()) {
      try {
        if (process.awaitEnded(Duration.ofNanos(Math.min(left, clock.step())))) {
          return ExitWaitOutcome.EXITED;
        }
      } catch (InterruptedException interruption) {
        interrupts.caught(interruption);
        if (!throughInterrupts) {
          return ExitWaitOutcome.INTERRUPTED;
        }
      }
    }
    return process.ended() ? ExitWaitOutcome.EXITED : ExitWaitOutcome.TIMED_OUT;
  }
}
