package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

final class EnvironmentOrderProbe {

  static final String NAMES_SOURCE =
      """
      #include <stdio.h>
      #include <string.h>
      extern char **environ;
      int main(void) {
        for (char **entry = environ; *entry != NULL; entry++) {
          const char *equals = strchr(*entry, '=');
          printf("%.*s\\n", equals == NULL ? (int) strlen(*entry) : (int) (equals - *entry), *entry);
        }
        return 0;
      }
      """;
  private static final Duration LIMIT = Duration.ofSeconds(10);

  private EnvironmentOrderProbe() {
  }

  static void main(String[] arguments) throws IOException {
    List<String> command = List.of(arguments[0]);
    Path directory = Path.of("")
        .toAbsolutePath();
    System.out.println("run=" + names(TestProcesses.run(command)));
    System.out.println("handing=" + names(TestProcesses.completed(TestProcesses.startWithoutTheWrapper(command, directory, Map.of()),
        LIMIT, command)));
    System.out.println("untouched=" + names(TestProcesses.completed(TestProcesses.start(command), LIMIT, command)));
  }

  private static String names(SandboxExecResult result) {
    return String.join(",", result.output()
        .lines()
        .toList());
  }
}
