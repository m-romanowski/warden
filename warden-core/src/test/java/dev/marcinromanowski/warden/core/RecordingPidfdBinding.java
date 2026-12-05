package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;

class RecordingPidfdBinding implements PidfdBinding {

  static final int DESCRIPTOR = 7;

  private final List<String> calls = new CopyOnWriteArrayList<>();
  private final Queue<Long> opens = new ConcurrentLinkedQueue<>();
  private final Queue<Integer> sends = new ConcurrentLinkedQueue<>();
  private final Queue<Integer> polls = new ConcurrentLinkedQueue<>();
  private final Queue<Integer> closes = new ConcurrentLinkedQueue<>();

  RecordingPidfdBinding opening(long... results) {
    for (long result : results) {
      opens.add(result);
    }
    return this;
  }

  RecordingPidfdBinding sending(int... results) {
    for (int result : results) {
      sends.add(result);
    }
    return this;
  }

  RecordingPidfdBinding polling(int... results) {
    for (int result : results) {
      polls.add(result);
    }
    return this;
  }

  RecordingPidfdBinding closing(int... results) {
    for (int result : results) {
      closes.add(result);
    }
    return this;
  }

  List<String> calls() {
    return List.copyOf(calls);
  }

  long callsOf(String call) {
    return calls.stream()
        .filter(made -> made.startsWith(call + " "))
        .count();
  }

  @Override
  public long open(long pid) {
    calls.add("pidfd_open " + pid);
    Long result = opens.poll();
    return result == null ? DESCRIPTOR : result;
  }

  @Override
  public int sendSignal(int descriptor, int signal) {
    calls.add("pidfd_send_signal " + descriptor + " " + signal);
    Integer result = sends.poll();
    return result == null ? 0 : result;
  }

  @Override
  public int poll(int descriptor, int timeoutMillis) {
    calls.add("poll " + descriptor + " " + timeoutMillis);
    Integer result = polls.poll();
    return result == null ? 0 : result;
  }

  @Override
  public int close(int descriptor) {
    calls.add("close " + descriptor);
    Integer result = closes.poll();
    return result == null ? 0 : result;
  }
}
