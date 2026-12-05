package dev.marcinromanowski.warden.core;

import java.util.Set;

final class DiagnosticsTarget {

  static final int MAXIMUM_LENGTH = 200;
  static final int MAXIMUM_METHOD_LENGTH = 32;

  private static final String CUT = "...";
  private static final String AUTHORITY_ENDS = "/?#";
  private static final String USER_INFO = "<user info>";
  private static final int ASCII_END = 0x80;
  private static final int BASIC_PLANE_END = 0x10000;
  private static final char ESCAPE = '\\';
  private static final Set<Integer> UNSEEN_TYPES = Set.of(
      (int) Character.CONTROL, (int) Character.FORMAT, (int) Character.SURROGATE, (int) Character.PRIVATE_USE,
      (int) Character.UNASSIGNED, (int) Character.LINE_SEPARATOR, (int) Character.PARAGRAPH_SEPARATOR
  );

  private DiagnosticsTarget() {
  }

  static String spelled(String target) {
    return boundedTarget(escaped(target));
  }

  static String method(String method) {
    return boundedMethod(escaped(method));
  }

  static String boundedTarget(String escaped) {
    return bounded(withoutUserInfo(escaped), MAXIMUM_LENGTH);
  }

  private static String withoutUserInfo(String target) {
    int slash = target.indexOf('/');
    boolean afterScheme = slash >= 0 && target.startsWith("//", slash) && (slash == 0 || target.charAt(slash - 1) == ':');
    int start = afterScheme ? slash + 2 : 0;
    int end = start;
    while (end < target.length() && AUTHORITY_ENDS.indexOf(target.charAt(end)) < 0) {
      end++;
    }
    int userInfoEnd = target.lastIndexOf('@', end - 1);
    return userInfoEnd < start ? target : target.substring(0, start) + USER_INFO + target.substring(userInfoEnd);
  }

  static String boundedMethod(String escaped) {
    return bounded(escaped, MAXIMUM_METHOD_LENGTH);
  }

  static String escaped(String text) {
    StringBuilder spelled = new StringBuilder();
    text.codePoints()
        .forEach(codePoint -> spelled.append(escaped(codePoint)));
    return spelled.toString();
  }

  static String escaped(int codePoint) {
    if (codePoint == ESCAPE) {
      return "\\\\";
    }
    if (!unseen(codePoint)) {
      return Character.toString(codePoint);
    }
    if (codePoint < ASCII_END) {
      return String.format("\\x%02x", codePoint);
    }
    return codePoint < BASIC_PLANE_END ? String.format("\\u%04x", codePoint) : String.format("\\U%08x", codePoint);
  }

  static String unseenEscaped(String line) {
    StringBuilder spelled = new StringBuilder();
    line.codePoints()
        .forEach(codePoint -> spelled.append(codePoint == ESCAPE ? Character.toString(codePoint) : escaped(codePoint)));
    return spelled.toString();
  }

  private static boolean unseen(int codePoint) {
    int type = Character.getType(codePoint);
    return UNSEEN_TYPES.contains(type) || type == Character.SPACE_SEPARATOR && codePoint != ' '
        || DefaultIgnorableCodePoints.contains(codePoint);
  }

  private static String bounded(String spelled, int bound) {
    if (spelled.length() <= bound) {
      return spelled;
    }
    int room = bound - CUT.length();
    int end = 0;
    int next = unitEnd(spelled, end);
    while (next <= room) {
      end = next;
      next = unitEnd(spelled, end);
    }
    return spelled.substring(0, end) + CUT;
  }

  private static int unitEnd(String spelled, int start) {
    if (spelled.charAt(start) != ESCAPE) {
      return spelled.offsetByCodePoints(start, 1);
    }
    return switch (spelled.charAt(start + 1)) {
      case 'x' -> start + "\\xNN".length();
      case 'u' -> start + "\\uNNNN".length();
      case 'U' -> start + "\\UNNNNNNNN".length();
      default -> start + "\\\\".length();
    };
  }
}
