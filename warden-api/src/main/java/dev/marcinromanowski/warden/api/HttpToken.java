package dev.marcinromanowski.warden.api;

final class HttpToken {

  private static final String PUNCTUATION = "!#$%&'*+-.^_`|~";

  private HttpToken() {
  }

  static boolean is(String text) {
    return !text.isEmpty() && text.chars()
        .allMatch(HttpToken::tokenCharacter);
  }

  private static boolean tokenCharacter(int character) {
    return character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
        || PUNCTUATION.indexOf(character) >= 0;
  }
}
