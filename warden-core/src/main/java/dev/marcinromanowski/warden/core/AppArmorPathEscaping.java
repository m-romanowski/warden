package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

final class AppArmorPathEscaping {

  private static final String UNESCAPED_PUNCTUATION = "/._-";
  private static final String JAVA_GLOB_METACHARACTERS = "\\*?[]{}";
  private static final char ESCAPE = '\\';
  private static final int OCTAL_DIGITS = 3;
  private static final int OCTAL_RADIX = 8;
  private static final int BYTE_MASK = 0xFF;
  private static final int ASCII_LIMIT = 128;

  private AppArmorPathEscaping() {
  }

  static String escapeLiteralPath(String path) {
    StringBuilder escaped = new StringBuilder(path.length());
    path.codePoints()
        .forEach(codePoint -> appendLiteral(escaped, codePoint));
    return escaped.toString();
  }

  static void appendLiteral(StringBuilder escaped, int codePoint) {
    for (byte encoded : Character.toString(codePoint)
        .getBytes(StandardCharsets.UTF_8)) {
      int octet = encoded & BYTE_MASK;
      if (isInert(octet)) {
        escaped.append((char) octet);
        continue;
      }
      escaped.append(ESCAPE)
          .append(octalDigits(octet));
    }
  }

  static String toJavaGlobPattern(String escapedPattern) {
    StringBuilder glob = new StringBuilder(escapedPattern.length());
    int index = 0;
    while (index < escapedPattern.length()) {
      char current = escapedPattern.charAt(index);
      if (current != ESCAPE) {
        glob.append(current);
        index++;
        continue;
      }
      AppArmorEscapedRun decoded = decodeRun(escapedPattern, index);
      decoded.text()
          .codePoints()
          .forEach(codePoint -> appendGlobLiteral(glob, codePoint));
      index = decoded.nextIndex();
    }
    return glob.toString();
  }

  private static void appendGlobLiteral(StringBuilder glob, int codePoint) {
    if (codePoint < ASCII_LIMIT && JAVA_GLOB_METACHARACTERS.indexOf(codePoint) >= 0) {
      glob.append(ESCAPE);
    }
    glob.appendCodePoint(codePoint);
  }

  private static String octalDigits(int octet) {
    String digits = Integer.toOctalString(octet);
    return "0".repeat(OCTAL_DIGITS - digits.length()) + digits;
  }

  private static boolean isInert(int octet) {
    if (octet >= ASCII_LIMIT) {
      return false;
    }
    char character = (char) octet;
    boolean alphanumeric = (character >= 'a' && character <= 'z')
        || (character >= 'A' && character <= 'Z')
        || (character >= '0' && character <= '9');
    return alphanumeric || UNESCAPED_PUNCTUATION.indexOf(character) >= 0;
  }

  private static AppArmorEscapedRun decodeRun(String escapedPattern, int start) {
    ByteArrayOutputStream octets = new ByteArrayOutputStream();
    int index = start;
    while (index < escapedPattern.length() && escapedPattern.charAt(index) == ESCAPE) {
      String digits = escapedPattern.substring(index + 1, index + 1 + OCTAL_DIGITS);
      octets.write(Integer.parseInt(digits, OCTAL_RADIX));
      index += 1 + OCTAL_DIGITS;
    }
    return new AppArmorEscapedRun(octets.toString(StandardCharsets.UTF_8), index);
  }
}
