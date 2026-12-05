package dev.marcinromanowski.warden.core;

import java.util.List;

record OwnAddressRowScenario(List<String> lines) {

  String value(String key) {
    List<String> found = starting(key + "=");
    return found.isEmpty() ? "missing " + key : found.getFirst()
        .substring(key.length() + 1);
  }

  List<String> starting(String start) {
    return lines.stream()
        .filter(line -> line.startsWith(start))
        .toList();
  }

  boolean has(String text) {
    return lines.stream()
        .anyMatch(line -> line.contains(text));
  }

  int index(String text) {
    for (int at = 0; at < lines.size(); at++) {
      if (lines.get(at)
          .contains(text)) {
        return at;
      }
    }
    return -1;
  }

  @Override
  public String toString() {
    return String.join("\n", lines);
  }
}
