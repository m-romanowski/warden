package dev.marcinromanowski.warden.core;

import java.lang.ref.Cleaner;
import java.lang.ref.Reference;

final class GatedInitPidfd implements InitPidfd {

  private final PidfdState state;
  private final Cleaner.Cleanable cleanable;

  GatedInitPidfd(PidfdState state, Cleaner cleaner) {
    this.state = state;
    this.cleanable = cleaner.register(this, state);
  }

  @Override
  public long pid() {
    return state.pid();
  }

  @Override
  public KillAnswer kill() {
    try {
      return state.kill();
    } finally {
      Reference.reachabilityFence(this);
    }
  }

  @Override
  public PollOutcome poll() {
    try {
      return state.poll();
    } finally {
      Reference.reachabilityFence(this);
    }
  }

  @Override
  public void published() {
    state.published();
  }

  @Override
  public void close(PidfdCloseReason why) {
    try {
      state.recordWhy(why);
      cleanable.clean();
    } finally {
      Reference.reachabilityFence(this);
    }
  }
}
