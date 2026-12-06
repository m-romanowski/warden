package dev.marcinromanowski.warden.core;

final class SbplString {

  private SbplString() {
  }

  static String literal(String value) {
    return "\"" + value.replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
        .replace("\r", "\\r") + "\"";
  }

}
