package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class ScriptedOuter extends ProcessDouble {

  static final long PID = 990_003;
  static final int EXIT = 7;
  static final String TIMED_WAIT = "WAIT bounded";
  static final String UNBOUNDED_WAIT = "WAIT unbounded";

  private final long[] now;
  private final List<String> events;
  private final Deque<ScriptedWait> answers;
  private boolean alive = true;

  private ScriptedOuter(long[] now, List<String> events, List<ScriptedWait> answers) {
    this.now = now;
    this.events = events;
    this.answers = new ArrayDeque<>(answers);
  }

  static ScriptedOuter answering(long[] now, List<String> events, ScriptedWait... answers) {
    return new ScriptedOuter(now, events, List.of(answers));
  }

  @Override
  public long pid() {
    return PID;
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    events.add(TIMED_WAIT);
    ScriptedWait answer = answers.isEmpty() ? ScriptedWait.STILL_RUNNING : answers.removeFirst();
    switch (answer) {
      case INTERRUPTED -> throw new InterruptedException("scripted");
      case EXITED -> {
        alive = false;
        return true;
      }
      default -> {
        now[0] += unit.toNanos(timeout);
        return false;
      }
    }
  }

  @Override
  public int waitFor() {
    events.add(UNBOUNDED_WAIT);
    alive = false;
    return EXIT;
  }

  @Override
  public boolean isAlive() {
    return alive;
  }

  @Override
  public int exitValue() {
    if (alive) {
      throw new IllegalThreadStateException();
    }
    return EXIT;
  }

  @Override
  public void destroy() {
    events.add("TERM outer");
  }

  @Override
  public Process destroyForcibly() {
    events.add("KILL outer");
    return this;
  }

  @Override
  public OutputStream getOutputStream() {
    return OutputStream.nullOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return InputStream.nullInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return InputStream.nullInputStream();
  }
}
