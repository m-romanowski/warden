package dev.marcinromanowski.warden.api;

/** Why {@link SandboxEndUnconfirmedException} could not confirm that a sandbox has ended. */
public enum SandboxEndUnconfirmedReason {
  /** The sandbox's pid-namespace init did not end within the close's bound. Linux only. */
  INIT_NOT_ENDED,
  /** The pid-namespace init ended, and the process warden started did not end within the close's bound. Linux only. */
  OUTER_NOT_ENDED,
  /** A scan started after the end was confirmed still found processes carrying the session's label. Linux only. */
  LABEL_CARRIERS_LEFT,
  /** The launch captured no pid-namespace init, and the session's label scan could not read {@code /proc}. Linux only. */
  NO_INIT_CAPTURED_AND_SCAN_REFUSED,
  /** The session's last scan still found members that did not end within the close's bound. macOS only. */
  MEMBERS_NOT_ENDED,
  /** The session's last scan found processes it could not decide were members or not. macOS only. */
  MEMBERS_UNDECIDED
}
