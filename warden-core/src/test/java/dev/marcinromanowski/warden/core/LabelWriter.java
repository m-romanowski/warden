package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

final class LabelWriter {

  private static final String SOURCE =
      """
      #define _GNU_SOURCE
      #include <fcntl.h>
      #include <stdio.h>
      #include <string.h>
      #include <sys/syscall.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        int out = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (argc != 2 || out < 0) {
          return 3;
        }
        for (;;) {
          static char context[4096];
          unsigned int size = sizeof context;
          memset(context, 0, sizeof context);
          long read = syscall(459, 100, context, &size, 0);
          dprintf(out, "%s\\n", read > 0 ? context + 32 : "unreadable");
          usleep(20000);
        }
      }
      """;

  private LabelWriter() {
  }

  static Path compiledIn(Path root) throws IOException {
    return ServiceRoutes.compile(root, "label-writer", SOURCE);
  }

  static Path writtenIn(Path root) {
    return root.resolve("labels");
  }

  static List<String> command(Path program, Path root) {
    return List.of(program.toString(), writtenIn(root)
        .toString());
  }

  static List<String> read(Path root) throws IOException {
    Path written = writtenIn(root);
    return Files.exists(written) ? Files.readAllLines(written) : List.of();
  }
}
