package dev.marcinromanowski.warden.api;

import java.io.Serial;

/**
 * Thrown when something a caller supplied cannot be turned into a profile for the current platform,
 * so the launch is refused rather than quietly given a different meaning. A mount or sandbox root
 * that would shadow a path warden itself binds raises {@link IllegalArgumentException} instead.
 */
public class SandboxRuleRejectedException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final String targetPattern;

  /** Creates the exception for the rule with the given pattern. */
  public SandboxRuleRejectedException(String message, String targetPattern) {
    super(message);
    this.targetPattern = targetPattern;
  }

  /** The pattern of the rule that was refused, or the path, when a mount or the root was. */
  public String targetPattern() {
    return targetPattern;
  }
}
