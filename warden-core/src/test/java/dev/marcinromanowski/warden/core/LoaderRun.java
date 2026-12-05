package dev.marcinromanowski.warden.core;

import java.util.Arrays;
import java.util.List;

record LoaderRun(int exit, String output) {

  String text() {
    return output;
  }

  List<String> entries() {
    return Arrays.stream(output.split("\0"))
        .filter(entry -> !entry.isEmpty())
        .toList();
  }
}
