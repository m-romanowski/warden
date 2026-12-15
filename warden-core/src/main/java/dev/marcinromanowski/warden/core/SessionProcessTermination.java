package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

final class SessionProcessTermination {
  private final BackendExit backend;
  private final MacOsSessionProcess session;
  private final Duration grace;
  private boolean interrupted;
  private Throwable failure;
  private boolean groupFailed;

  private SessionProcessTermination(BackendExit backend, MacOsSessionProcess session, Duration grace) {
    this.backend = backend;
    this.session = session;
    this.grace = grace;
  }

  static void stop(Process process, Duration grace) {
    if (process instanceof MacOsSessionProcess started) {
      stop(started, grace);
      return;
    }
    stop(BackendExit.of(process), grace);
  }

  static void stop(MacOsSessionProcess session, Duration grace) {
    run(new SessionProcessTermination(session.exitRead(), session, grace));
  }

  static void stop(BackendExit backend, Duration grace) {
    run(new SessionProcessTermination(backend, null, grace));
  }

  private static void run(SessionProcessTermination termination) {
    termination.interrupted = Thread.interrupted();
    try {
      ResourceCleanup.runAll(termination::terminate, () -> {
        if (termination.session != null) {
          termination.session.finish();
        }
      });
    } finally {
      if (termination.interrupted | Thread.interrupted()) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private void terminate() {
    Set<ProcessHandle> observed = new LinkedHashSet<>();
    discoverInitiallyInto(observed);
    terminateKnownProcesses(observed);
    if (failure instanceof Error error) {
      throw error;
    }
    if (failure instanceof RuntimeException exception) {
      throw exception;
    }
  }

  private boolean backendRunning() {
    return !backend.ended();
  }

  private void terminateKnownProcesses(Set<ProcessHandle> observed) {
    if (!possiblyAlive(this::backendRunning) && observed.isEmpty()) {
      return;
    }
    if (session != null) {
      attempt(session::resumeEmbeddedBeforeTermination);
    }
    long gracefulDeadline = System.nanoTime() + grace.toNanos();
    observed.forEach(handle -> signalKnownHandle(handle, false));
    allowParentToReap(observed, gracefulDeadline);
    discoverInto(observed);
    if (possiblyAlive(this::backendRunning)) {
      attempt(() -> backend.signal(BackendSignal.TERM));
    }
    awaitTermination(observed, false, gracefulDeadline);
    discoverInto(observed);
    if (session != null) {
      attempt(() -> signalGroup(session, "-KILL"));
    }
    awaitTermination(observed, true, System.nanoTime() + grace.toNanos());
  }

  private void discoverInto(Set<ProcessHandle> observed) {
    attempt(() -> observed.addAll(descendants()));
  }

  private void discoverInitiallyInto(Set<ProcessHandle> observed) {
    if (session == null) {
      discoverInto(observed);
      return;
    }
    Duration limit = grace.compareTo(Duration.ofMillis(100)) < 0 ? grace : Duration.ofMillis(100);
    attempt(() -> observed.addAll(session.payloadDescendantsForTermination(limit)));
  }

  private void allowParentToReap(Set<ProcessHandle> observed, long gracefulDeadline) {
    long deadline = Math.min(gracefulDeadline, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(100));
    while (possiblyAlive(this::backendRunning) && observed.stream()
        .anyMatch(handle -> possiblyAlive(handle::isAlive)) && System.nanoTime() < deadline) {
      pause(deadline - System.nanoTime());
    }
  }

  private void awaitTermination(Set<ProcessHandle> observed, boolean force, long deadline) {
    interrupted |= Thread.interrupted();
    long nextDiscovery = 0;
    long nextHandlePoll = 0;
    boolean descendantsAlive = !observed.isEmpty();
    boolean groupAlive = false;
    while (true) {
      long now = System.nanoTime();
      if (now >= nextDiscovery) {
        observed.removeIf(handle -> !possiblyAlive(handle::isAlive));
        discoverInto(observed);
        nextDiscovery = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(50);
      }
      if (now >= nextHandlePoll) {
        descendantsAlive = pollObserved(observed, force);
        groupAlive = probeGroup(force);
        nextHandlePoll = now + TimeUnit.MILLISECONDS.toNanos(5);
      }
      if (!possiblyAlive(this::backendRunning) && !descendantsAlive && !groupAlive) {
        return;
      }
      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) {
        return;
      }
      pause(remaining);
    }
  }

  private boolean pollObserved(Set<ProcessHandle> observed, boolean force) {
    if (force) {
      forceObservedProcesses(observed);
    }
    return observed.stream()
        .anyMatch(handle -> possiblyAlive(handle::isAlive));
  }

  private boolean probeGroup(boolean force) {
    if (!force || groupFailed || session == null) {
      return false;
    }
    boolean[] exists = {false};
    attempt(() -> exists[0] = signalGroup(session, "-0"));
    return exists[0];
  }

  private void pause(long remaining) {
    try {
      TimeUnit.NANOSECONDS.sleep(Math.max(0, Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(1))));
    } catch (InterruptedException _) {
      interrupted = true;
    }
  }

  private boolean signalGroup(MacOsSessionProcess session, String signal) {
    try {
      return session.signalGroup(signal);
    } catch (RuntimeException | Error thrown) {
      groupFailed = true;
      throw thrown;
    } finally {
      interrupted |= Thread.interrupted();
    }
  }

  private void forceObservedProcesses(Set<ProcessHandle> observed) {
    observed.forEach(handle -> signalKnownHandle(handle, true));
    if (possiblyAlive(this::backendRunning)) {
      attempt(() -> backend.signal(BackendSignal.KILL));
    }
  }

  private void signalKnownHandle(ProcessHandle handle, boolean force) {
    attempt(() -> {
      if (!handle.isAlive()) {
        return;
      }
      if (force) {
        handle.destroyForcibly();
      } else {
        handle.destroy();
      }
    });
  }

  private void attempt(Runnable step) {
    try {
      step.run();
    } catch (RuntimeException | Error thrown) {
      recordFailure(thrown);
    } finally {
      interrupted |= Thread.interrupted();
    }
  }

  private boolean possiblyAlive(BooleanSupplier observation) {
    try {
      return observation.getAsBoolean();
    } catch (RuntimeException | Error thrown) {
      recordFailure(thrown);
      return true;
    } finally {
      interrupted |= Thread.interrupted();
    }
  }

  private void recordFailure(Throwable thrown) {
    if (failure == null) {
      failure = thrown;
    } else if (!repeats(failure, thrown) && Arrays.stream(failure.getSuppressed())
        .noneMatch(earlier -> repeats(earlier, thrown))) {
      failure.addSuppressed(thrown);
    } else if (failure != thrown) {
      Arrays.stream(thrown.getSuppressed())
          .forEach(this::recordFailure);
    }
  }

  private static boolean repeats(Throwable earlier, Throwable thrown) {
    return earlier == thrown
        || (earlier.getClass() == thrown.getClass() && Objects.equals(earlier.getMessage(), thrown.getMessage()));
  }

  private List<ProcessHandle> descendants() {
    if (session != null) {
      return session.payloadDescendants();
    }
    return backend.descendants()
        .toList();
  }
}
