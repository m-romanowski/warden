package dev.marcinromanowski.warden.core;

import java.io.Serial;

final class PidfdRefusedException extends RuntimeException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final String call;
  private final boolean triedAgainLater;
  private final int errno;

  PidfdRefusedException(String call, String outcome, boolean triedAgainLater, int errno) {
    super(call + " " + outcome);
    this.call = call;
    this.triedAgainLater = triedAgainLater;
    this.errno = errno;
  }

  static PidfdRefusedException failed(String call, int errno) {
    return new PidfdRefusedException(call, "failed with " + Errno.named(errno), Errno.atTheDescriptorOrMemoryLimit(errno), errno);
  }

  int errno() {
    return errno;
  }

  String call() {
    return call;
  }

  boolean triedAgainLater() {
    return triedAgainLater;
  }
}
