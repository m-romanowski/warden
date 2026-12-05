package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.GlobLiteral;
import dev.marcinromanowski.warden.api.GlobToken;
import dev.marcinromanowski.warden.api.RulePath;

final class ExactPathSpelling {

  private ExactPathSpelling() {
  }

  static String of(RulePath exactPath) {
    if (!exactPath.namesOneExactPath()) {
      throw new IllegalArgumentException(exactPath.pattern() + " carries a wildcard, so it names more than a path");
    }
    StringBuilder spelled = new StringBuilder();
    for (GlobToken token : exactPath.tokens()) {
      if (token instanceof GlobLiteral(int codePoint)) {
        spelled.appendCodePoint(codePoint);
      }
    }
    return spelled.toString();
  }
}
