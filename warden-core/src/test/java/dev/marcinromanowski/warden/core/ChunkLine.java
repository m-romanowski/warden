package dev.marcinromanowski.warden.core;

import java.util.OptionalLong;

final class ChunkLine {

  private static final String TOKEN_PUNCTUATION = "!#$%&'*+-.^_`|~";
  private static final String HEX_DIGITS = "0123456789ABCDEFabcdef";
  private static final int NOT_FOUND = -1;

  private ChunkLine() {
  }

  static OptionalLong sizeOf(CharSequence line) {
    int at = 0;
    while (at < line.length() && line.charAt(at) == ' ') {
      at++;
    }
    int digitsStart = at;
    while (at < line.length() && HEX_DIGITS.indexOf(line.charAt(at)) >= 0) {
      at++;
    }
    if (!extensionsFrom(line, at)) {
      return OptionalLong.empty();
    }
    try {
      return OptionalLong.of(Long.parseLong(line, digitsStart, at, 16));
    } catch (NumberFormatException _) {
      return OptionalLong.empty();
    }
  }

  static boolean isTrailerField(CharSequence line) {
    int at = tokenEnd(line, 0);
    if (at == NOT_FOUND || at == line.length() || line.charAt(at) != ':') {
      return false;
    }
    for (at++; at < line.length(); at++) {
      if (!isFieldValueByte(line.charAt(at))) {
        return false;
      }
    }
    return true;
  }

  private static boolean extensionsFrom(CharSequence line, int start) {
    int at = start;
    while (at < line.length()) {
      int semicolon = blanksEnd(line, at);
      if (semicolon == line.length() || line.charAt(semicolon) != ';') {
        return false;
      }
      int name = blanksEnd(line, semicolon + 1);
      if (name == line.length()) {
        return name == semicolon + 1;
      }
      at = tokenEnd(line, name);
      if (at == NOT_FOUND) {
        return false;
      }
      int equals = blanksEnd(line, at);
      if (equals < line.length() && line.charAt(equals) == '=') {
        int value = blanksEnd(line, equals + 1);
        at = value < line.length() && line.charAt(value) == '"' ? quotedEnd(line, value) : tokenEnd(line, value);
        if (at == NOT_FOUND) {
          return false;
        }
      }
    }
    return true;
  }

  private static int blanksEnd(CharSequence line, int start) {
    int at = start;
    while (at < line.length() && (line.charAt(at) == ' ' || line.charAt(at) == '\t')) {
      at++;
    }
    return at;
  }

  private static int tokenEnd(CharSequence line, int start) {
    int at = start;
    while (at < line.length() && isTokenByte(line.charAt(at))) {
      at++;
    }
    return at == start ? NOT_FOUND : at;
  }

  private static int quotedEnd(CharSequence line, int openingQuote) {
    int at = openingQuote + 1;
    while (at < line.length()) {
      char next = line.charAt(at);
      if (next == '"') {
        return at + 1;
      }
      if (next == '\\') {
        if (at + 1 == line.length() || !isEscapableByte(line.charAt(at + 1))) {
          return NOT_FOUND;
        }
        at += 2;
      } else if (isQuotedTextByte(next)) {
        at++;
      } else {
        return NOT_FOUND;
      }
    }
    return NOT_FOUND;
  }

  private static boolean isTokenByte(char next) {
    return next >= '0' && next <= '9' || next >= 'A' && next <= 'Z' || next >= 'a' && next <= 'z'
        || TOKEN_PUNCTUATION.indexOf(next) >= 0;
  }

  private static boolean isQuotedTextByte(char next) {
    return next == '\t' || next == ' ' || next == 0x21 || next >= 0x23 && next <= 0x5B || next >= 0x5D && next <= 0x7E
        || next >= 0x80 && next <= 0xFF;
  }

  private static boolean isEscapableByte(char next) {
    return next == '\t' || next == ' ' || next >= 0x21 && next <= 0x7E || next >= 0x80 && next <= 0xFF;
  }

  private static boolean isFieldValueByte(char next) {
    return isEscapableByte(next);
  }
}
