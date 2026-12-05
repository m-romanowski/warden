package dev.marcinromanowski.warden.api;

/** One element of a parsed {@link RulePath} pattern - see that class for the language. */
public sealed interface GlobToken permits GlobLiteral, GlobWildcard {
}
