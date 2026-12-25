package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

final class LoaderProbe {

  static final String GCONV_CHARSET = "WARDENPROBE";

  private static final String CONSTRUCTOR =
      """
      #include <fcntl.h>
      #include <stdio.h>
      #include <string.h>
      #include <unistd.h>

      static void text(const char *path, char *into, size_t size, int link) {
        snprintf(into, size, "unreadable");
        if (link) {
          ssize_t n = readlink(path, into, size - 1);
          if (n > 0) into[n] = 0;
          return;
        }
        int fd = open(path, O_RDONLY);
        if (fd < 0) return;
        ssize_t n = read(fd, into, size - 1);
        close(fd);
        if (n > 0) {
          into[n] = 0;
          char *end = strchr(into, '\\n');
          if (end) *end = 0;
        }
      }

      __attribute__((constructor)) static void probe(void) {
        char exe[512], label[512], mnt[128];
        text("/proc/self/exe", exe, sizeof exe, 1);
        text("/proc/self/attr/current", label, sizeof label, 0);
        text("/proc/self/ns/mnt", mnt, sizeof mnt, 1);
        int fd = open("%s", O_WRONLY | O_APPEND | O_CREAT, 0600);
        if (fd < 0) return;
        dprintf(fd, "%%s|%%s|%%s\\n", exe, label, mnt);
        close(fd);
      }
      """;

  private static final String GCONV_ENTRY_POINTS =
      """

      int gconv_init(void *step) {
        return 1;
      }

      int gconv(void *step, void *data, const unsigned char **in, const unsigned char *end, unsigned char **out,
          unsigned long *irreversible, int flush, int consume) {
        return 1;
      }
      """;

  private LoaderProbe() {
  }

  static Path library(Path library, Path marker) throws IOException {
    return library(library, marker, "");
  }

  private static Path library(Path library, Path marker, String entryPoints) throws IOException {
    Path source = library.resolveSibling(library.getFileName() + ".c");
    Files.writeString(source, CONSTRUCTOR.formatted(marker) + entryPoints);
    SandboxExecResult compiled = TestProcesses.run(List.of("/usr/bin/cc", "-shared", "-fPIC", "-o", library.toString(), source.toString()));
    if (compiled.exitCode() != 0) {
      throw new IllegalStateException("the probe library did not compile: " + compiled.output());
    }
    return library;
  }

  static Path gconvModules(Path directory, Path marker) throws IOException {
    Files.createDirectories(directory);
    library(directory.resolve(GCONV_CHARSET + ".so"), marker, GCONV_ENTRY_POINTS);
    Files.writeString(directory.resolve("gconv-modules"), "module " + GCONV_CHARSET + "// INTERNAL " + GCONV_CHARSET + " 1\n"
        + "module INTERNAL " + GCONV_CHARSET + "// " + GCONV_CHARSET + " 1\n");
    return directory;
  }

  static List<String[]> loads(Path marker) throws IOException {
    if (!Files.exists(marker)) {
      return List.of();
    }
    return Files.readAllLines(marker)
        .stream()
        .map(line -> line.split("\\|", -1))
        .toList();
  }
}
