package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Map;

record BrokeredLaunchOutcome(
    String output,
    String processes,
    Map<String, String> files,
    List<String> lines,
    List<String> credentials,
    List<String> bodies
) {

  List<String> filesHolding(String text) {
    return files.entrySet()
        .stream()
        .filter(file -> file.getValue()
            .contains(text))
        .map(Map.Entry::getKey)
        .toList();
  }

  List<String> foundByThePayload() {
    return output.lines()
        .filter(line -> line.startsWith("HOLDS:"))
        .map(line -> line.substring("HOLDS:".length()))
        .toList();
  }
}
