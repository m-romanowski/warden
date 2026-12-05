package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

final class FakeInitPidfd implements InitPidfd {

  static final long PID = 990_001;

  final AtomicInteger kills = new AtomicInteger();
  final List<PidfdCloseReason> closes = new CopyOnWriteArrayList<>();
  private final List<String> events;
  private final Supplier<PollOutcome> polls;
  private final Supplier<KillAnswer> killing;

  private final long pid;

  FakeInitPidfd() {
    this(new CopyOnWriteArrayList<>(), answering(PollOutcome.READABLE), answering(KillAnswer.SENT));
  }

  FakeInitPidfd(List<String> events, Supplier<PollOutcome> polls, Supplier<KillAnswer> killing) {
    this(PID, events, polls, killing);
  }

  FakeInitPidfd(long pid, List<String> events, Supplier<PollOutcome> polls, Supplier<KillAnswer> killing) {
    this.pid = pid;
    this.events = events;
    this.polls = polls;
    this.killing = killing;
  }

  private static <T> Supplier<T> answering(T answer) {
    return () -> answer;
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public KillAnswer kill() {
    kills.incrementAndGet();
    events.add("KILL init");
    return killing.get();
  }

  @Override
  public PollOutcome poll() {
    return polls.get();
  }

  @Override
  public void published() {
  }

  @Override
  public void close(PidfdCloseReason why) {
    closes.add(why);
    events.add("CLOSE " + why);
  }
}
