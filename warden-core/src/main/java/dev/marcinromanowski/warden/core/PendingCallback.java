package dev.marcinromanowski.warden.core;

import java.nio.channels.SelectableChannel;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import org.eclipse.jetty.io.EofException;
import org.eclipse.jetty.util.Callback;

final class PendingCallback implements Callback {

  private final SelectableChannel channel;
  private final Callback callback;
  private final Consumer<PendingCallback> completion;
  private final AtomicBoolean completed = new AtomicBoolean();

  PendingCallback(SelectableChannel channel, Callback callback, Consumer<PendingCallback> completion) {
    this.channel = Preconditions.nonNull(channel, "channel");
    this.callback = Preconditions.nonNull(callback, "callback");
    this.completion = Preconditions.nonNull(completion, "completion");
  }

  SelectableChannel channel() {
    return channel;
  }

  @Override
  public void succeeded() {
    if (completed.compareAndSet(false, true)) {
      completion.accept(this);
      callback.succeeded();
    }
  }

  @Override
  public void failed(Throwable failure) {
    if (completed.compareAndSet(false, true)) {
      completion.accept(this);
      callback.failed(failure);
    }
  }

  void clientLeft() {
    failed(new EofException(RefusalReason.CLIENTS_CONNECTION));
  }

  @Override
  public InvocationType getInvocationType() {
    return callback.getInvocationType();
  }
}
