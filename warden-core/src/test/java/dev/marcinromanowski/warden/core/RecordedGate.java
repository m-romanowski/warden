package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.List;

final class RecordedGate implements LaunchGate {

  static final String DROPPED = "dropped the launcher's reader";
  static final String LET_GO = "let go";
  static final String CLOSED = "closed the gate";

  private final List<String> events;
  private final boolean refusing;

  private RecordedGate(List<String> events, boolean refusing) {
    this.events = events;
    this.refusing = refusing;
  }

  static RecordedGate into(List<String> events) {
    return new RecordedGate(events, false);
  }

  static RecordedGate refusingInto(List<String> events) {
    return new RecordedGate(events, true);
  }

  @Override
  public void dropTheLaunchersReader() {
    events.add(DROPPED);
  }

  @Override
  public void letGo() throws IOException {
    events.add(LET_GO);
    if (refusing) {
      throw new IOException(Errno.named(Errno.EPIPE));
    }
  }

  @Override
  public void close() {
    events.add(CLOSED);
  }
}
