package dev.marcinromanowski.warden.api;

import java.io.Serial;

/**
 * Thrown when a launch refuses something its caller supplied rather than quietly giving it a
 * different meaning: a rule, a mount or the sandbox root the current platform cannot honour, or a
 * mount or root that would shadow a path warden itself binds. Every refusal a launch makes of its
 * caller's request raises this type, so a caller catching {@link SandboxEstablishmentException} sees
 * each of them. An environment variable warden sets itself is refused earlier, when the request is
 * built, with an {@link IllegalArgumentException}.
 */
public class SandboxRuleRejectedException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 2L;

  private final String targetPattern;
  private final SandboxRuleRejectedReason reason;

  /** Creates the exception for the rule with the given pattern, or for the mount or root at the given path. */
  public SandboxRuleRejectedException(String message, String targetPattern, SandboxRuleRejectedReason reason) {
    super(message);
    this.targetPattern = targetPattern;
    this.reason = Preconditions.nonNull(reason, "reason");
  }

  /**
   * What was refused: a rule's pattern or reason, or a mount's or the root's path.
   *
   * @return the refused value
   */
  public String targetPattern() {
    return targetPattern;
  }

  /** Why it was refused, by what a caller can do about it. */
  public SandboxRuleRejectedReason reason() {
    return reason;
  }
}
