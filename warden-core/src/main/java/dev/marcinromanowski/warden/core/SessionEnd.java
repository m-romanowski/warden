package dev.marcinromanowski.warden.core;

import java.time.Duration;

final class SessionEnd {

  static final Duration END_BOUND = Duration.ofSeconds(2);

  private final InitPidfd init;

  SessionEnd(InitPidfd init) {
    this.init = init;
  }

  long initPid() {
    return init.pid();
  }

  boolean initGone() {
    return init.ended();
  }

  KillAnswer killInit() {
    return init.kill();
  }

  boolean awaitEnd(BackendExit outer) {
    return init.awaitEnd(END_BOUND, outer);
  }

  void close(PidfdCloseReason why) {
    init.close(why);
  }
}
