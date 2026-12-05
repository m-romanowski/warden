package dev.marcinromanowski.warden.core;

import java.nio.channels.SelectableChannel;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import org.eclipse.jetty.io.SelectorManager;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.util.Callback;

final class PendingCallbacks implements SelectorManager.AcceptListener {

  private final Executor executor;
  private final Map<SelectableChannel, Set<PendingCallback>> byChannel = new ConcurrentHashMap<>();

  PendingCallbacks(Executor executor) {
    this.executor = Preconditions.nonNull(executor, "executor");
  }

  Callback track(Request request, Callback callback) {
    Object transport = request.getConnectionMetaData()
        .getConnection()
        .getEndPoint()
        .getTransport();
    if (!(transport instanceof SelectableChannel channel)) {
      return callback;
    }
    PendingCallback pending = new PendingCallback(channel, callback, this::forget);
    byChannel.computeIfAbsent(channel, opened -> ConcurrentHashMap.newKeySet())
        .add(pending);
    if (!channel.isOpen()) {
      onClosed(channel);
    }
    return pending;
  }

  int trackedCount() {
    return byChannel.values()
        .stream()
        .mapToInt(Set::size)
        .sum();
  }

  @Override
  public void onClosed(SelectableChannel channel) {
    Set<PendingCallback> left = byChannel.remove(channel);
    if (left == null || left.isEmpty()) {
      return;
    }
    Runnable failing = () -> left.forEach(PendingCallback::clientLeft);
    try {
      executor.execute(failing);
    } catch (RejectedExecutionException _) {
      failing.run();
    }
  }

  private void forget(PendingCallback pending) {
    Set<PendingCallback> onTheChannel = byChannel.get(pending.channel());
    if (onTheChannel != null) {
      onTheChannel.remove(pending);
    }
  }
}
