package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Duration;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.Supplier;

final class SessionProcessStarter {

  static final Duration START_BOUND = Duration.ofSeconds(30);
  static final String THREAD_NAME = "warden-sandbox-session-start";

  private static final Duration LIVENESS_CHECK = Duration.ofMillis(100);
  private static final SessionProcessStarter SHARED = new SessionProcessStarter(
      START_BOUND,
      serve -> SandboxThreads.namedDaemonThread(THREAD_NAME, serve)
  );

  private final BlockingQueue<SessionStart> waiting = new LinkedBlockingQueue<>();
  private final Duration bound;
  private final Thread thread;

  SessionProcessStarter(Duration bound, Function<Runnable, Thread> threads) {
    this.bound = bound;
    this.thread = threads.apply(this::serve);
    thread.start();
  }

  static SessionProcessStarter shared() {
    return SHARED;
  }

  private void serve() {
    while (true) {
      try {
        waiting.take()
            .run();
      } catch (Throwable _) {
        Thread.interrupted();
      }
    }
  }

  Process start(Supplier<Process> start) {
    return start(start, outer -> BwrapSandboxedProcessLauncher.exitAfterTheStart(outer, FfmPidfdBinding::link));
  }

  Process start(Supplier<Process> start, Function<Process, BackendExit> exits) {
    SessionStart request = new SessionStart(start, exits);
    waiting.add(request);
    long deadline = System.nanoTime() + bound.toNanos();
    boolean interrupted = false;
    try {
      while (true) {
        try {
          return request.outcomeWithin(LIVENESS_CHECK);
        } catch (InterruptedException interruption) {
          interrupted = true;
          request.abandon(begun -> new InterruptedSessionStart("The launching thread was interrupted while thread " + thread.getName()
              + " started the sandboxed process, so warden let no payload go. " + whatHappensNext(begun), interruption, request.ended()));
        } catch (TimeoutException _) {
          abandonIfOver(request, deadline);
        } catch (ExecutionException failed) {
          throw asItself(failed.getCause());
        }
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private void abandonIfOver(SessionStart request, long deadline) {
    if (!thread.isAlive()) {
      request.abandon(_ -> new SessionStartAbandonedException(deadThread(), request.ended()));
      return;
    }
    if (System.nanoTime() - deadline >= 0) {
      request.abandon(begun -> new SessionStartAbandonedException("Starting the sandboxed process did not finish within " + bound.toMillis()
          + " ms on thread " + thread.getName() + ", which starts every session in this JVM one at a time. " + whatHappensNext(begun),
          request.ended()));
    }
  }

  private static String whatHappensNext(boolean begun) {
    if (begun) {
      return "It destroys this start if that ever finishes, and the session is released only after that.";
    }
    return "This start never began, so nothing was started and the session is released at once.";
  }

  private String deadThread() {
    return "Thread " + thread.getName() + " is dead, so this JVM can start no sandboxed process:"
        + " a session dies with the thread that started it, and only that thread may start one.";
  }

  private static RuntimeException asItself(Throwable failure) {
    if (failure instanceof Error error) {
      throw error;
    }
    if (failure instanceof RuntimeException runtime) {
      return runtime;
    }
    return new SandboxEstablishmentException("Failed to start sandboxed process", failure);
  }
}
