package dev.marcinromanowski.warden.api;

/** The three wildcards a {@link RulePath} pattern can carry. */
public enum GlobWildcard implements GlobToken {
  /** {@code "**"} - spans path separators. */
  ANY_PATH,
  /** {@code "*"} - spans one path segment. */
  ANY_SEGMENT,
  /** {@code "?"} - one character within a segment. */
  SINGLE_CHARACTER
}
