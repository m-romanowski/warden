package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.channels.SelectableChannel;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.io.SelectorManager;
import org.eclipse.jetty.util.thread.Scheduler;

final class SessionBudget implements SelectorManager.AcceptListener {

  static final int REFUSING = 64;
  static final long FLUSH_MILLIS = 500;

  private final int served;
  private final Runnable afterCheck;
  private final Set<SelectableChannel> servedChannels = new HashSet<>();
  private final Map<SelectableChannel, String> refusingChannels = new HashMap<>();
  private Consumer<String> lines = SessionBudget::unwritten;
  private Executor pool = Runnable::run;
  private Scheduler scheduler;
  private long closedAtAccept;

  SessionBudget(int served) {
    this(served, SessionBudget::unheld);
  }

  SessionBudget(int served, Runnable afterCheck) {
    if (served < 1) {
      throw new IllegalArgumentException("a session serves at least one connection");
    }
    this.served = served;
    this.afterCheck = Preconditions.nonNull(afterCheck, "afterCheck");
  }

  synchronized void writesTo(Consumer<String> sink, Executor executor, Scheduler timer) {
    lines = Preconditions.nonNull(sink, "sink");
    pool = Preconditions.nonNull(executor, "executor");
    scheduler = Preconditions.nonNull(timer, "timer");
  }

  @Override
  public void onAccepting(SelectableChannel channel) {
    boolean closes;
    synchronized (this) {
      int servedNow = servedChannels.size();
      int refusingNow = refusingChannels.size();
      afterCheck.run();
      closes = servedNow >= served && refusingNow >= REFUSING;
      if (servedNow < served) {
        servedChannels.add(channel);
      } else if (!closes) {
        refusingChannels.put(channel, "refused=connection-cap served=" + servedNow + " refusing=" + (refusingNow + 1));
      }
    }
    if (closes) {
      closeAtAccept(channel);
    }
  }

  @Override
  public void onAcceptFailed(SelectableChannel channel, Throwable cause) {
    forget(channel);
  }

  @Override
  public void onClosed(SelectableChannel channel) {
    forget(channel);
  }

  Optional<String> refusal(EndPoint endPoint) {
    if (!(endPoint.getTransport() instanceof SelectableChannel channel)) {
      return Optional.empty();
    }
    synchronized (this) {
      return Optional.ofNullable(refusingChannels.get(channel));
    }
  }

  void write(String line) {
    Consumer<String> sink;
    synchronized (this) {
      sink = lines;
    }
    sink.accept(line);
  }

  synchronized int servedCount() {
    return servedChannels.size();
  }

  synchronized int refusingCount() {
    return refusingChannels.size();
  }

  void flush() {
    long count;
    synchronized (this) {
      count = closedAtAccept;
      closedAtAccept = 0;
    }
    if (count > 0) {
      write("closed-at-accept=" + count);
    }
  }

  private synchronized void forget(SelectableChannel channel) {
    servedChannels.remove(channel);
    refusingChannels.remove(channel);
  }

  private void closeAtAccept(SelectableChannel channel) {
    closeQuietly(channel);
    Scheduler timer;
    Executor executor;
    synchronized (this) {
      closedAtAccept++;
      if (closedAtAccept > 1) {
        return;
      }
      timer = scheduler;
      executor = pool;
    }
    if (timer == null) {
      return;
    }
    try {
      timer.schedule(() -> flushOn(executor), FLUSH_MILLIS, TimeUnit.MILLISECONDS);
    } catch (RejectedExecutionException _) {
      return;
    }
  }

  private void flushOn(Executor executor) {
    try {
      executor.execute(this::flush);
    } catch (RejectedExecutionException _) {
      return;
    }
  }

  private static void closeQuietly(SelectableChannel channel) {
    try {
      channel.close();
    } catch (IOException _) {
      return;
    }
  }

  private static void unwritten(String line) {
    Preconditions.nonNull(line, "line");
  }

  private static void unheld() {
    return;
  }
}
