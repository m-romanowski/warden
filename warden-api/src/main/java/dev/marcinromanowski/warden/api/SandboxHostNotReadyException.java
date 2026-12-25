package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.nio.file.Path;
import java.util.Objects;
import java.util.OptionalInt;

/**
 * Thrown by {@link SandboxedProcessLauncher#launch} when the host has to be set up or repaired before a launch, or a launch
 * with the given tools, can succeed. {@link #reason()} says what the caller has to do, and trying again without it fails the
 * same way. No payload of that launch started. A refusal that a rule, a mount or the root of the request causes, and a read
 * that failed for another cause than a missing file or a missing permission, stay a plain {@link
 * SandboxEstablishmentException}.
 */
public final class SandboxHostNotReadyException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  private static final int NONE = -1;

  private final SandboxHostNotReadyReason reason;
  private final String path;
  private final int installedContract;
  private final int requiredContract;

  /**
   * Creates the exception for the given reason, the file, directory or program it is about, and the contract numbers,
   * which only {@link SandboxHostNotReadyReason#OTHER_CONTRACT} has. The cause may be null.
   */
  public SandboxHostNotReadyException(String message, Throwable cause, SandboxHostNotReadyReason reason, Path path,
      OptionalInt installedContract, OptionalInt requiredContract) {
    super(message, cause);
    this.reason = Objects.requireNonNull(reason, "reason");
    this.path = Objects.requireNonNull(path, "path")
        .toString();
    this.installedContract = installedContract.orElse(NONE);
    this.requiredContract = requiredContract.orElse(NONE);
  }

  /** What the caller has to do. */
  public SandboxHostNotReadyReason reason() {
    return reason;
  }

  /**
   * The file, directory or program at fault. Where a component on the way to a program is missing, belongs to another user,
   * can be written by others or lies on a file system warden refuses, it is that component and not the program, which the
   * message names.
   */
  public Path path() {
    return Path.of(path);
  }

  /** The contract of the installed policy helper, empty when it declares none or no number, as an early release did. */
  public OptionalInt installedContract() {
    return installedContract == NONE ? OptionalInt.empty() : OptionalInt.of(installedContract);
  }

  /** The contract this release needs, present with {@link SandboxHostNotReadyReason#OTHER_CONTRACT}. */
  public OptionalInt requiredContract() {
    return requiredContract == NONE ? OptionalInt.empty() : OptionalInt.of(requiredContract);
  }
}
