package dev.marcinromanowski.warden.core;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

final class ExactEnvironment {

  private static final long CHILD_LIMIT_SECONDS = 360;
  private static final long UNCHANGED_STACK = 0;
  private static final String SOURCE =
      """
      #include <stdio.h>
      #include <stdlib.h>
      #include <sys/resource.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        if (argc < 4) {
          return 64;
        }
        long stack = atol(argv[2]);
        if (stack > 0) {
          struct rlimit limit;
          getrlimit(RLIMIT_STACK, &limit);
          limit.rlim_cur = (rlim_t) stack * 1024;
          if (setrlimit(RLIMIT_STACK, &limit) != 0) {
            perror("setrlimit");
            return 67;
          }
        }
        FILE *file = fopen(argv[1], "rb");
        if (file == NULL) {
          return 65;
        }
        static char block[16 << 20];
        size_t length = fread(block, 1, sizeof block, file);
        fclose(file);
        char **environment = calloc(length + 1, sizeof(char *));
        size_t count = 0;
        size_t start = 0;
        for (size_t at = 0; at < length; at++) {
          if (block[at] == 0) {
            environment[count++] = block + start;
            start = at + 1;
          }
        }
        execve(argv[3], argv + 3, environment);
        perror("execve");
        return 66;
      }
      """;

  private ExactEnvironment() {
  }

  static Map<String, String> probe(Path scratch, Path root, List<byte[]> environment, String scenario) throws Exception {
    return probe(scratch, root, environment, scenario, UNCHANGED_STACK);
  }

  static Map<String, String> probe(Path scratch, Path root, List<byte[]> environment, String scenario, long stackKib, String... more)
      throws Exception {
    Path directory = Files.createDirectories(scratch.resolve("exact-environment-" + System.nanoTime()));
    Path source = Files.writeString(directory.resolve("exact.c"), SOURCE);
    Path helper = directory.resolve("exact");
    SandboxExecResult compiled = TestProcesses.run(List.of("/usr/bin/cc", "-O2", "-o", helper.toString(), source.toString()));
    if (compiled.exitCode() != 0) {
      throw new IllegalStateException("the exact environment helper did not compile: " + compiled.output());
    }
    Path block = directory.resolve("environment");
    try (OutputStream out = Files.newOutputStream(block)) {
      for (byte[] entry : environment) {
        out.write(entry);
        out.write(0);
      }
    }
    String java = Path.of(System.getProperty("java.home"), "bin", "java")
        .toString();
    List<String> command = new ArrayList<>(List.of(helper.toString(), block.toString(), String.valueOf(stackKib), java,
        "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), PayloadParityProbe.class.getName(), scenario,
        root.toString()));
    command.addAll(List.of(more));
    Process process = TestProcesses.start(command, root, Map.of());
    String output = new String(process.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    boolean ended = process.waitFor(CHILD_LIMIT_SECONDS, TimeUnit.SECONDS);
    Map<String, String> reported = PayloadParityProbe.reported(output);
    System.out.println("OBSERVED " + scenario + " child ended " + ended + " variables " + environment.size() + " reported "
        + abbreviated(reported));
    return reported;
  }

  static byte[] entry(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }

  private static Map<String, String> abbreviated(Map<String, String> reported) {
    Map<String, String> shown = new TreeMap<>();
    reported.forEach((key, value) -> shown.put(key, value.length() > 400 ? value.substring(0, 400) + "... (" + value.length()
        + " chars)" : value));
    return shown;
  }
}
