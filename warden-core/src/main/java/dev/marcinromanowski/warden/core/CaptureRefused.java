package dev.marcinromanowski.warden.core;

final class CaptureRefused extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final boolean unfollowable;
  private final boolean interrupted;

  private CaptureRefused(String reason, boolean unfollowable, Throwable cause) {
    this(reason, unfollowable, false, cause);
  }

  private CaptureRefused(String reason, boolean unfollowable, boolean interrupted, Throwable cause) {
    super(reason, cause, false, false);
    this.unfollowable = unfollowable;
    this.interrupted = interrupted;
  }

  static CaptureRefused interrupted(String reason) {
    return new CaptureRefused(reason, false, true, null);
  }

  boolean interrupted() {
    return interrupted;
  }

  static CaptureRefused because(String reason) {
    return new CaptureRefused(reason, false, null);
  }

  static CaptureRefused unfollowable(String reason, Throwable cause) {
    return new CaptureRefused(reason, true, cause);
  }

  boolean leavesTheEndUnfollowable() {
    return unfollowable;
  }
}
