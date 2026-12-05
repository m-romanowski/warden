package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.GlobLiteral;
import dev.marcinromanowski.warden.api.GlobToken;
import dev.marcinromanowski.warden.api.GlobWildcard;
import dev.marcinromanowski.warden.api.RulePath;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

final class PatternCoverage {

  private static final byte SEPARATOR = (byte) '/';

  private PatternCoverage() {
  }

  static boolean covers(RulePath pattern, Path candidate) {
    List<GlobToken> tokens = rootedTheWayTheClauseIs(pattern.tokens());
    byte[] text = candidate.toString()
        .getBytes(StandardCharsets.UTF_8);
    Boolean[][] decided = new Boolean[tokens.size() + 1][text.length + 1];
    return reaches(tokens, 0, text, 0, decided);
  }

  private static List<GlobToken> rootedTheWayTheClauseIs(List<GlobToken> tokens) {
    if (!tokens.isEmpty() && tokens.get(0) instanceof GlobLiteral(int codePoint) && codePoint == '/') {
      return tokens;
    }
    List<GlobToken> rooted = new ArrayList<>(tokens.size() + 1);
    rooted.add(new GlobLiteral('/'));
    rooted.addAll(tokens);
    return List.copyOf(rooted);
  }

  private static boolean reaches(
      List<GlobToken> tokens,
      int tokenIndex,
      byte[] text,
      int textIndex,
      Boolean[][] decided
  ) {
    Boolean already = decided[tokenIndex][textIndex];
    if (already != null) {
      return already;
    }
    boolean answer = worksOut(tokens, tokenIndex, text, textIndex, decided);
    decided[tokenIndex][textIndex] = answer;
    return answer;
  }

  private static boolean worksOut(
      List<GlobToken> tokens,
      int tokenIndex,
      byte[] text,
      int textIndex,
      Boolean[][] decided
  ) {
    if (tokenIndex == tokens.size()) {
      return textIndex == text.length;
    }
    GlobToken token = tokens.get(tokenIndex);
    if (token instanceof GlobWildcard wildcard) {
      return spans(wildcard, tokens, tokenIndex, text, textIndex, decided);
    }
    GlobLiteral literal = (GlobLiteral) token;
    byte[] expected = Character.toString(literal.codePoint())
        .getBytes(StandardCharsets.UTF_8);
    if (!theLiteralSitsHere(text, textIndex, expected)) {
      return false;
    }
    return reaches(tokens, tokenIndex + 1, text, textIndex + expected.length, decided);
  }

  private static boolean theLiteralSitsHere(byte[] text, int textIndex, byte[] expected) {
    if (textIndex + expected.length > text.length) {
      return false;
    }
    for (int offset = 0; offset < expected.length; offset++) {
      if (text[textIndex + offset] != expected[offset]) {
        return false;
      }
    }
    return true;
  }

  private static boolean spans(
      GlobWildcard wildcard,
      List<GlobToken> tokens,
      int tokenIndex,
      byte[] text,
      int textIndex,
      Boolean[][] decided
  ) {
    if (wildcard == GlobWildcard.SINGLE_CHARACTER) {
      return oneByteWithinTheSegment(tokens, tokenIndex, text, textIndex, decided);
    }
    boolean crossesSeparators = wildcard == GlobWildcard.ANY_PATH;
    for (int taken = textIndex; taken <= text.length; taken++) {
      if (reaches(tokens, tokenIndex + 1, text, taken, decided)) {
        return true;
      }
      if (taken < text.length && !crossesSeparators && text[taken] == SEPARATOR) {
        return false;
      }
    }
    return false;
  }

  private static boolean oneByteWithinTheSegment(
      List<GlobToken> tokens,
      int tokenIndex,
      byte[] text,
      int textIndex,
      Boolean[][] decided
  ) {
    if (textIndex >= text.length || text[textIndex] == SEPARATOR) {
      return false;
    }
    return reaches(tokens, tokenIndex + 1, text, textIndex + 1, decided);
  }
}
