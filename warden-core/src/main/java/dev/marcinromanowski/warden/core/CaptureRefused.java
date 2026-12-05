package dev.marcinromanowski.warden.core;

final class CaptureRefused extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final boolean unfollowable;

  private CaptureRefused(String reason, boolean unfollowable, Throwable cause) {
    super(reason, cause, false, false);
    this.unfollowable = unfollowable;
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
