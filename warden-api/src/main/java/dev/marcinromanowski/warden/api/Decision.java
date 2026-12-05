package dev.marcinromanowski.warden.api;

/**
 * The outcome of evaluating a rule against a real access attempt. {@code ASK} behaves
 * differently per rule domain - see {@link FilesystemRule} and {@link NetworkAskHandler}.
 */
public enum Decision {
  /** The access is permitted, and loses to any overlapping deny. */
  ALLOW,
  /**
   * The access is permitted and out-ranks any overlapping deny, which an {@link #ALLOW} never
   * does. The target names one exact path, with no wildcard in it, and never reaches a directory
   * on either platform - see {@link FilesystemRule}.
   */
  ALLOW_EXCEPTION,
  /** The access is refused. */
  DENY,
  /** No rule resolved this with a definite allow/deny - see the consuming rule type for how this is handled. */
  ASK;

  /** Whether a filesystem rule carrying this decision becomes a refusal in both generators. */
  public boolean foldsIntoDeny() {
    return switch (this) {
      case DENY, ASK -> true;
      case ALLOW, ALLOW_EXCEPTION -> false;
    };
  }

  /** Whether a filesystem rule carrying this decision becomes a grant in both generators. */
  public boolean permitsAccess() {
    return !foldsIntoDeny();
  }
}
