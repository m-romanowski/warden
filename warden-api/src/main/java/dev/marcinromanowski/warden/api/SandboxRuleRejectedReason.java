package dev.marcinromanowski.warden.api;

/**
 * Why {@link SandboxRuleRejectedException} refused a rule, a mount or the sandbox root, by what a caller can do about it.
 *
 * <p>No value is a reason to leave out a deny or an ask without knowing what that opens. The reason does not say whether a
 * deny, an ask, an exception, an allow, a mount or the root was refused. The caller finds that by {@link
 * SandboxRuleRejectedException#targetPattern()}, and where several of its rules carry that pattern and one of them is a deny,
 * it treats the refusal as one of the deny. A later release may add a value: an unknown one means do not launch.
 */
public enum SandboxRuleRejectedReason {
  /** The shape or the text of the rule cannot be carried, whatever the machine. It has to be written differently. */
  UNSUPPORTED_RULE,
  /**
   * The rule is a sound deny, and this platform cannot refuse the kinds it names. It has to be left out here, and what it
   * denies stays open on this platform. Where that matters, name a kind that this platform refuses as well.
   */
  UNSUPPORTED_ON_THIS_PLATFORM,
  /**
   * The path cannot be resolved as the machine is now, or it resolves to a name no rule can carry, the filesystem root
   * among them. Inside a tree that a sandboxed process may write, that process may have made it so, in this session or an
   * earlier one. So never answer it by leaving a deny or an ask out, which would open what it closes: look at the path from
   * outside the sandbox and put it right, or do not launch. An exception or a mount can be left out safely.
   */
  PATH_UNRESOLVABLE,
  /**
   * The path of an exception, a mount or the root resolves to another name than the one given, or changed that name during
   * the launch. Never answer it by resolving the path and passing the result on: a sandboxed process may have chosen where it
   * leads, and an exception would open that file against every deny, a mount would bring that directory in. Look at the path
   * from outside the sandbox first, or do not launch.
   */
  PATH_RESOLVES_ELSEWHERE,
  /** The path overlaps one that warden itself needs, grants or denies. Narrow the rule, or choose another place. */
  PATH_TAKEN_BY_WARDEN,
  /** An exception names a path where this launch puts no file of the caller. It can be left out safely. */
  PATH_NOT_IN_THE_SANDBOX
}
