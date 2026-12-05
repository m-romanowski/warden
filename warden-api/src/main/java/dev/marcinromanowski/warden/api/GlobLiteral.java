package dev.marcinromanowski.warden.api;

/**
 * One literal character of a pattern, wildcards the caller escaped included.
 *
 * @param codePoint the character this token stands for
 */
public record GlobLiteral(int codePoint) implements GlobToken {
}
