package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.List;

final class ListeningPorts {

  private ListeningPorts() {
  }

  static List<String> ofThisJvm() throws IOException {
    List<String> command = List.of("lsof", "-a", "-nP", "-p", String.valueOf(ProcessHandle.current()
        .pid()), "-iTCP", "-sTCP:LISTEN");
    return TestProcesses.run(command)
        .output()
        .lines()
        .filter(line -> line.contains("(LISTEN)"))
        .map(line -> line.replaceAll("^.* (\\S+:\\d+) \\(LISTEN\\)$", "$1"))
        .sorted()
        .toList();
  }

  static long unixDescriptors() throws IOException {
    List<String> command = List.of("lsof", "-a", "-nP", "-p", String.valueOf(ProcessHandle.current()
        .pid()), "-U");
    return TestProcesses.run(command)
        .output()
        .lines()
        .skip(1)
        .count();
  }

  static long jettyPoolThreads() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(thread -> thread.getName()
            .startsWith("qtp"))
        .count();
  }
}
