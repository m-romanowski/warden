package dev.marcinromanowski.warden.api;

/** Why {@link SandboxEndUnconfirmedException} could not confirm that a Linux sandbox has ended. */
public enum SandboxEndUnconfirmedReason {
  /** The sandbox's pid-namespace init did not end within the close's bound. */
  INIT_NOT_ENDED,
  /** The pid-namespace init ended, and the process warden started did not end within the close's bound. */
  OUTER_NOT_ENDED,
  /** A scan started after the end was confirmed still found processes carrying the session's label. */
  LABEL_CARRIERS_LEFT,
  /** The launch captured no pid-namespace init, and the session's label scan could not read {@code /proc}. */
  NO_INIT_CAPTURED_AND_SCAN_REFUSED
}
