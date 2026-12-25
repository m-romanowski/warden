package dev.marcinromanowski.warden.api;

import java.util.ArrayList;
import java.util.List;

final class GlobPattern {

  private static final char ESCAPE = '\\';
  private static final char UNSUPPORTED_QUOTE = '"';
  private static final char UNSUPPORTED_NUL = '\0';
  private static final String REFUSED_CONSTRUCTS = "[]{}";
  private static final char WILDCARD = '*';
  private static final char SINGLE_CHARACTER_WILDCARD = '?';
  private static final char SEPARATOR = '/';

  private GlobPattern() {
  }

  static List<GlobToken> parse(String globPattern) {
    String expanded = Preconditions.nonBlank(globPattern, "globPattern");
    List<GlobToken> tokens = new ArrayList<>();
    int index = 0;
    while (index < expanded.length()) {
      int codePoint = expanded.codePointAt(index);
      int width = Character.charCount(codePoint);
      requireCarryable(codePoint, expanded);
      if (codePoint == ESCAPE) {
        index = appendEscaped(tokens, expanded, index + width);
        continue;
      }
      if (REFUSED_CONSTRUCTS.indexOf(codePoint) >= 0) {
        throw refusedConstruct((char) codePoint, expanded);
      }
      if (codePoint == SINGLE_CHARACTER_WILDCARD) {
        tokens.add(GlobWildcard.SINGLE_CHARACTER);
        index += width;
        continue;
      }
      if (codePoint == WILDCARD) {
        boolean recursive = index + width < expanded.length() && expanded.charAt(index + width) == WILDCARD;
        appendWildcard(tokens, recursive ? GlobWildcard.ANY_PATH : GlobWildcard.ANY_SEGMENT);
        index += recursive ? width + 1 : width;
        continue;
      }
      appendLiteral(tokens, codePoint);
      index += width;
    }
    List<GlobToken> parsed = List.copyOf(tokens);
    requireNoNavigationSegment(parsed, expanded);
    return parsed;
  }

  private static void requireNoNavigationSegment(List<GlobToken> tokens, String pattern) {
    List<GlobToken> segment = new ArrayList<>();
    for (GlobToken token : tokens) {
      if (isSeparator(token)) {
        requireNotNavigation(segment, pattern);
        segment.clear();
        continue;
      }
      segment.add(token);
    }
    requireNotNavigation(segment, pattern);
  }

  private static void requireNotNavigation(List<GlobToken> segment, String pattern) {
    if (!isDots(segment, 1) && !isDots(segment, 2)) {
      return;
    }
    String message = "Unsupported sandbox rule pattern: it carries \".\" or \"..\" as a whole path"
        + " segment. Both platforms canonicalise a path before matching it, so a rule written that"
        + " way names a path no process can open and enforces nothing - a deny spelled with a"
        + " relative path segment is silently absent rather than refused. No filename can be \".\" or"
        + " \"..\", so write the path those segments resolve to. Pattern: " + pattern;
    throw new SandboxRuleRejectedException(message, pattern, SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  private static boolean isDots(List<GlobToken> segment, int count) {
    return segment.size() == count
        && segment.stream()
            .allMatch(token -> token instanceof GlobLiteral literal && literal.codePoint() == '.');
  }

  private static void appendWildcard(List<GlobToken> tokens, GlobWildcard wildcard) {
    if (!tokens.isEmpty() && tokens.getLast() == GlobWildcard.ANY_PATH) {
      return;
    }
    tokens.add(wildcard);
  }

  private static void appendLiteral(List<GlobToken> tokens, int codePoint) {
    if (codePoint == SEPARATOR && !tokens.isEmpty() && isSeparator(tokens.getLast())) {
      return;
    }
    tokens.add(new GlobLiteral(codePoint));
  }

  private static boolean isSeparator(GlobToken token) {
    return token instanceof GlobLiteral literal && literal.codePoint() == SEPARATOR;
  }

  private static int appendEscaped(List<GlobToken> tokens, String pattern, int index) {
    if (index >= pattern.length()) {
      String message = "Unsupported sandbox rule pattern: it ends in a backslash with nothing to"
          + " escape. A backslash makes the next character literal, so a trailing one names no path."
          + " Write \"\\\\\" for a path whose real name ends in a backslash. Pattern: " + pattern;
      throw new SandboxRuleRejectedException(message, pattern, SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
    int codePoint = pattern.codePointAt(index);
    requireCarryable(codePoint, pattern);
    appendLiteral(tokens, codePoint);
    return index + Character.charCount(codePoint);
  }

  private static void requireCarryable(int codePoint, String pattern) {
    if (codePoint == UNSUPPORTED_QUOTE) {
      String message = "Unsupported character in sandbox rule pattern: a double quote ('\"')."
          + " macOS Seatbelt takes a rule pattern as a regex inside a #\"...\" literal, whose only"
          + " terminator is that same character and which has no escape for it, so a pattern"
          + " containing one cannot be expressed there at all. Refused on Linux as well, where it"
          + " could be expressed, so that one rule list does not mean two different policies."
          + " Pattern: " + pattern;
      throw new SandboxRuleRejectedException(message, pattern, SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
    if (codePoint == UNSUPPORTED_NUL) {
      String message = "Unsupported character in sandbox rule pattern: a NUL byte. No filesystem"
          + " path can contain one, so this pattern names nothing. Pattern: " + pattern;
      throw new SandboxRuleRejectedException(message, pattern, SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
  }

  private static SandboxRuleRejectedException refusedConstruct(char construct, String pattern) {
    return new SandboxRuleRejectedException(
        "Unsupported construct in sandbox rule pattern: '" + construct + "'. Neither AppArmor nor"
            + " Seatbelt has a character class or an alternation, and emitting one as text produces"
            + " a rule that matches a filename spelled that way and nothing else - a deny written"
            + " like that enforces nothing. Write one rule per alternative, or escape the character"
            + " as \"\\" + construct + "\" if a real path holds it. Pattern: " + pattern,
        pattern,
        SandboxRuleRejectedReason.UNSUPPORTED_RULE
    );
  }
}
