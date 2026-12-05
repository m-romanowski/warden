package dev.marcinromanowski.warden.core;

record KillAnswer(KillKind kind, int errno) {

  static final KillAnswer SENT = new KillAnswer(KillKind.SENT, 0);
  static final KillAnswer ENDED = new KillAnswer(KillKind.ENDED, 0);
  static final KillAnswer CLOSED = new KillAnswer(KillKind.FAILED, 0);

  static KillAnswer failed(int errno) {
    return new KillAnswer(KillKind.FAILED, errno);
  }

  boolean failed() {
    return kind == KillKind.FAILED;
  }

  String described() {
    if (kind != KillKind.FAILED) {
      return kind.name();
    }
    return errno == 0 ? "FAILED, the pidfd was already closed" : "FAILED with " + Errno.named(errno);
  }
}
