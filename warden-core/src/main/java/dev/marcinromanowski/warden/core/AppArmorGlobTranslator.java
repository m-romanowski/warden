package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.GlobLiteral;
import dev.marcinromanowski.warden.api.GlobToken;
import dev.marcinromanowski.warden.api.GlobWildcard;
import dev.marcinromanowski.warden.api.RulePath;

final class AppArmorGlobTranslator {

  private AppArmorGlobTranslator() {
  }

  static String toAppArmorPattern(RulePath target) {
    StringBuilder pattern = new StringBuilder();
    RulePath required = Preconditions.nonNull(target, "target");
    for (GlobToken token : required.tokens()) {
      switch (token) {
        case GlobLiteral literal -> AppArmorPathEscaping.appendLiteral(pattern, literal.codePoint());
        case GlobWildcard.ANY_PATH -> pattern.append("**");
        case GlobWildcard.ANY_SEGMENT -> pattern.append('*');
        case GlobWildcard.SINGLE_CHARACTER -> pattern.append('?');
      }
    }
    return absolute(pattern.toString());
  }

  private static String absolute(String pattern) {
    return pattern.startsWith("/") ? pattern : "/" + pattern;
  }
}
