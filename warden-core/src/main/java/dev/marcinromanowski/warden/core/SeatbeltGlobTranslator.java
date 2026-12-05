package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.GlobLiteral;
import dev.marcinromanowski.warden.api.GlobToken;
import dev.marcinromanowski.warden.api.GlobWildcard;
import dev.marcinromanowski.warden.api.RulePath;

final class SeatbeltGlobTranslator {

  private static final String REGEX_METACHARACTERS = "^$.|+*?()[]{}\\";

  private SeatbeltGlobTranslator() {
  }

  static String toRegex(RulePath target) {
    StringBuilder regex = new StringBuilder("^");
    RulePath required = Preconditions.nonNull(target, "target");
    for (GlobToken token : required.tokens()) {
      switch (token) {
        case GlobLiteral literal -> appendLiteral(regex, literal.codePoint());
        case GlobWildcard.ANY_PATH -> regex.append(".*");
        case GlobWildcard.ANY_SEGMENT -> regex.append("[^/]*");
        case GlobWildcard.SINGLE_CHARACTER -> regex.append("[^/]");
      }
    }
    return regex.append('$')
        .toString();
  }

  static String toTrailingSegmentRegex(String segment) {
    StringBuilder regex = new StringBuilder("/");
    Preconditions.nonBlank(segment, "segment")
        .codePoints()
        .forEach(codePoint -> appendLiteral(regex, codePoint));
    return regex.append('$')
        .toString();
  }

  private static void appendLiteral(StringBuilder regex, int codePoint) {
    if (REGEX_METACHARACTERS.indexOf(codePoint) >= 0) {
      regex.append('\\');
    }
    regex.appendCodePoint(codePoint);
  }
}
