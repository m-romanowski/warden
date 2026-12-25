package dev.marcinromanowski.warden.api;

/**
 * What a host lacks before a launch can succeed, one value for each different thing a caller can do about it. The three
 * values for tools concern every launch with these tools, the others every launch.
 *
 * <p>No value is a reason to trust a file again without looking at it. A later release may add a value: an unknown one means do
 * not launch.
 */
public enum SandboxHostNotReadyReason {
  /** The install step has not run: the session store, the policy directory or the policy helper is missing. Linux only. */
  NOT_INSTALLED,
  /** The session store belongs to another user. The install step serves one user, so a new run takes it from that one. Linux only. */
  INSTALLED_FOR_ANOTHER_USER,
  /**
   * The policy helper speaks another contract than this release. With a lower number, or none, run the install step of this
   * release. A higher number comes from a newer warden: update this program, because the install step of this release would
   * take the helper away from the newer one. Linux only.
   */
  OTHER_CONTRACT,
  /** A part is there, and not as the install step leaves it. Look at it before the step runs again. Linux only. */
  INSTALLATION_ALTERED,
  /**
   * The user has no grant, or a later sudoers rule takes it back: sudo refused to run the policy helper without a password.
   * Linux only.
   */
  SUDO_GRANT_MISSING,
  /**
   * A program that warden runs does not exist at its path. Install it again from its source, or name another path. In a tree
   * that a sandboxed process may write, a program of an earlier session may have removed it.
   */
  HOST_TOOL_MISSING,
  /**
   * The program at the end of the way is not the one that was meant: its bytes do not have the sha256 given for it, or it is
   * no program of the kind warden needs, such as a file that is not executable, a script, or a sudo that is not setuid root.
   * Never answer it by taking over a new sha256 or by repairing the file without knowing where the change comes from: in a
   * tree that a sandboxed process may write, a program of an earlier session may have written the file, and warden would run
   * it outside the sandbox. Install it again from its source, name the right program, or do not launch.
   */
  HOST_TOOL_CHANGED,
  /**
   * The way to a program that warden runs is open to others: a component of it, or the program itself, belongs to another
   * user, or to the launching user with no sha256 given, can be written by others, cannot be read, or lies on a file system
   * warden refuses. Close it to others, name another path, or give the sha256 of a program you trust. What others could
   * write there may have changed before, so where that is in doubt install the program again.
   */
  HOST_TOOL_REFUSED
}
