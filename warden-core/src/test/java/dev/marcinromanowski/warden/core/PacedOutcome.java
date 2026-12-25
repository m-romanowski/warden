package dev.marcinromanowski.warden.core;

import java.util.List;

record PacedOutcome(List<String> statuses, List<String> lines, List<String> rawHeads) {

  List<String> refusals() {
    return lines.stream()
        .filter(line -> line.contains(" refused=") || line.contains(" failed-without-answer "))
        .toList();
  }
}
