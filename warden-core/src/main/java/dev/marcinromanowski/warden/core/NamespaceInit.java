package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

final class NamespaceInit {

  private static final Path PROC = Path.of("/proc");
  private static final String NAMESPACE_PIDS = "NSpid:";
  private static final String INIT = "1";

  private final Path proc;

  NamespaceInit(Path proc) {
    this.proc = proc;
  }

  static NamespaceInit onThisHost() {
    return new NamespaceInit(PROC);
  }

  boolean is(ProcessHandle handle) {
    return is(handle.pid());
  }

  boolean is(long pid) {
    try {
      return namesInit(Files.readString(proc.resolve(String.valueOf(pid))
          .resolve("status"), StandardCharsets.ISO_8859_1));
    } catch (IOException | RuntimeException unreadable) {
      return false;
    }
  }

  static boolean namesInit(String status) {
    return status.lines()
        .filter(line -> line.startsWith(NAMESPACE_PIDS))
        .map(line -> line.substring(NAMESPACE_PIDS.length())
            .trim()
            .split("\\s+"))
        .anyMatch(pids -> pids.length > 1 && INIT.equals(pids[pids.length - 1]));
  }
}
