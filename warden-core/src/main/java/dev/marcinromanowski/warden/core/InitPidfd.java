package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

interface InitPidfd {

  long END_POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(1);

  long pid();

  KillAnswer kill();

  PollOutcome poll();

  void published();

  void close(PidfdCloseReason why);

  default boolean ended() {
    return poll() == PollOutcome.READABLE;
  }

  default boolean awaitEnd(Duration bound, BackendExit outer) {
    long deadline = System.nanoTime() + bound.toNanos();
    boolean interrupted = false;
    try {
      while (true) {
        if (ended() && outer.ended()) {
          return true;
        }
        if (System.nanoTime() - deadline >= 0) {
          return false;
        }
        LockSupport.parkNanos(END_POLL_NANOS);
        interrupted |= Thread.interrupted();
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }
}
