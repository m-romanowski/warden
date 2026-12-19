package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

final class PortKeeperWatch {

  private final PortKeeperKernel kernel;
  private final Map<Long, PortKeeperWatched> armed = new HashMap<>();
  private PortKeeperEvents events;

  PortKeeperWatch(PortKeeperKernel kernel) {
    this.kernel = Preconditions.nonNull(kernel, "kernel");
  }

  synchronized int arm(MacOsPortKeeperToken token, SessionOutbox outbox, Runnable ended) {
    Preconditions.nonNull(outbox, "outbox");
    Preconditions.nonNull(ended, "ended");
    if (events == null) {
      PortKeeperEvents opened = kernel.events();
      events = opened;
      SandboxThreads.namedDaemonThread("warden-port-keeper-watch", () -> watch(opened))
          .start();
    }
    int errno = events.add(token);
    if (errno != 0) {
      wakeIfNoneArmed();
      return errno;
    }
    armed.put(token.uniqueId(), new PortKeeperWatched(token, outbox, ended));
    return 0;
  }

  synchronized void releasing(MacOsPortKeeperToken token) {
    if (armed.remove(token.uniqueId()) != null) {
      wakeIfNoneArmed();
    }
  }

  synchronized boolean armed(MacOsPortKeeperToken token) {
    return armed.containsKey(token.uniqueId());
  }

  private void wakeIfNoneArmed() {
    if (armed.isEmpty() && events != null) {
      events.wake();
    }
  }

  private void watch(PortKeeperEvents opened) {
    boolean watching = true;
    while (watching) {
      OptionalLong exited;
      try {
        exited = opened.next();
      } catch (RuntimeException | Error failure) {
        Throwable reactions = unwatchAll(opened, failure);
        LaunchCleanup.throwIfPresent(failure instanceof Error ? LaunchCleanup.carried(failure, reactions) : reactions);
        return;
      }
      PortKeeperWatched lost;
      synchronized (this) {
        lost = exited.isPresent() ? armed.remove(exited.getAsLong()) : null;
      }
      if (lost != null) {
        MacOsPortKeeperToken token = lost.token();
        queue(lost, "macOS port keeper pid " + token.pid() + " unique ID " + Long.toUnsignedString(token.uniqueId())
            + " ended at monotonic " + kernel.nanoTime() + " ns while it held its session's ports");
        try {
          react(lost);
        } catch (Error failure) {
          LaunchCleanup.throwIfPresent(LaunchCleanup.carried(failure, unwatchAll(opened, failure)));
        }
      }
      synchronized (this) {
        watching = !endIfNoneArmed(opened);
      }
    }
  }

  private Throwable unwatchAll(PortKeeperEvents opened, Throwable failure) {
    List<PortKeeperWatched> unwatched;
    synchronized (this) {
      unwatched = new ArrayList<>(armed.values());
      armed.clear();
      endIfNoneArmed(opened);
    }
    Throwable carried = null;
    for (PortKeeperWatched keeper : unwatched) {
      queue(keeper, "macOS port keeper pid " + keeper.token()
          .pid() + " is no longer watched: " + failure);
      try {
        react(keeper);
      } catch (Error reaction) {
        carried = LaunchCleanup.carried(carried, reaction);
      }
    }
    return carried;
  }

  private static void queue(PortKeeperWatched keeper, String line) {
    try {
      keeper.outbox()
          .append(LineClass.EVENT, line);
    } catch (RuntimeException defect) {
      DiagnosticsThread.ofThisLoader()
          .fail(defect);
    }
  }

  private static void react(PortKeeperWatched keeper) {
    try {
      keeper.ended()
          .run();
    } catch (RuntimeException defect) {
      DiagnosticsThread.ofThisLoader()
          .fail(defect);
    }
  }

  private boolean endIfNoneArmed(PortKeeperEvents opened) {
    if (!armed.isEmpty()) {
      return false;
    }
    if (events == opened) {
      events = null;
    }
    opened.close();
    return true;
  }
}
