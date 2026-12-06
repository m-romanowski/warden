package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

final class MacOsPayloadDescendants implements AutoCloseable {
  private final ProcessHandle root;
  private final Predicate<ProcessHandle> excluded;
  private final BooleanSupplier rootRunning;
  private final Set<ProcessHandle> observed = new LinkedHashSet<>();
  private final ReentrantLock discovery = new ReentrantLock();
  private ScheduledExecutorService observer;
  private Throwable failure;
  private volatile boolean closed;

  MacOsPayloadDescendants(ProcessHandle root, Predicate<ProcessHandle> excluded) {
    this(root, excluded, root::isAlive);
  }

  MacOsPayloadDescendants(ProcessHandle root, Predicate<ProcessHandle> excluded, BooleanSupplier rootRunning) {
    this.root = root;
    this.excluded = excluded;
    this.rootRunning = rootRunning;
    discover();
  }

  synchronized void watch() {
    if (closed || observer != null) {
      return;
    }
    observer = Executors.newSingleThreadScheduledExecutor(
        runnable -> SandboxThreads.namedDaemonThread("warden-macos-payload-descendants", runnable));
    observer.scheduleWithFixedDelay(this::poll, 0, 10, TimeUnit.MILLISECONDS);
  }

  void refresh() {
    if (closed || !discovery.tryLock()) {
      return;
    }
    try {
      discover();
    } catch (RuntimeException | Error thrown) {
      recordFailure(thrown);
    } finally {
      discovery.unlock();
    }
  }

  void refreshForTermination(Duration maximumWait) {
    if (closed || !acquireDiscovery(maximumWait)) {
      return;
    }
    try {
      discover();
    } catch (RuntimeException | Error thrown) {
      recordFailure(thrown);
    } finally {
      discovery.unlock();
    }
  }

  private boolean acquireDiscovery(Duration maximumWait) {
    try {
      return discovery.tryLock(maximumWait.toNanos(), TimeUnit.NANOSECONDS);
    } catch (InterruptedException ignored) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }

  synchronized List<ProcessHandle> snapshot() {
    observed.removeIf(this::endedOrExcluded);
    return List.copyOf(observed);
  }

  @Override
  public synchronized void close() {
    closed = true;
    stopObserver();
    if (failure instanceof Error error) {
      throw error;
    }
    if (failure instanceof RuntimeException exception) {
      throw exception;
    }
  }

  private void poll() {
    refresh();
    synchronized (this) {
      try {
        if (!rootRunning.getAsBoolean() && snapshot()
            .isEmpty()) {
          stopObserver();
        }
      } catch (RuntimeException | Error thrown) {
        recordFailure(thrown);
      }
    }
  }

  private boolean endedOrExcluded(ProcessHandle handle) {
    try {
      return !handle.isAlive() || excluded.test(handle);
    } catch (RuntimeException | Error thrown) {
      recordFailure(thrown);
      return false;
    }
  }

  private synchronized void recordFailure(Throwable thrown) {
    if (failure == null) {
      failure = thrown;
    } else if (failure != thrown) {
      failure.addSuppressed(thrown);
    }
    stopObserver();
  }

  private void discover() {
    Set<ProcessHandle> owners = new LinkedHashSet<>(snapshot());
    if (rootRunning.getAsBoolean() && root.isAlive()) {
      owners.add(root);
    }
    List<ProcessHandle> frontier = owners.stream()
        .filter(owner -> owner.equals(root) || owner.parent()
            .filter(owners::contains)
            .isEmpty())
        .toList();
    for (ProcessHandle owner : frontier) {
      discoverFrom(owner);
    }
  }

  private void discoverFrom(ProcessHandle owner) {
    if (!owner.isAlive()) {
      return;
    }
    List<ProcessHandle> candidates;
    try (var descendants = owner.descendants()) {
      candidates = descendants.toList();
    }
    if (!owner.isAlive()) {
      return;
    }
    for (ProcessHandle candidate : candidates) {
      if (candidate.isAlive() && belongsTo(candidate, owner)) {
        retain(candidate);
      }
    }
  }

  private synchronized void retain(ProcessHandle accepted) {
    if (closed) {
      return;
    }
    observed.add(accepted);
  }

  private boolean belongsTo(ProcessHandle candidate, ProcessHandle owner) {
    Set<ProcessHandle> visited = new LinkedHashSet<>();
    ProcessHandle current = candidate;
    while (visited.add(current)) {
      if (excluded.test(current)) {
        return false;
      }
      if (current.equals(owner)) {
        return owner.isAlive();
      }
      var parent = current.parent();
      if (parent.isEmpty()) {
        return false;
      }
      current = parent.orElseThrow();
    }
    return false;
  }

  private void stopObserver() {
    if (observer != null) {
      observer.shutdownNow();
    }
  }
}
