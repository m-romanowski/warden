package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

final class EncodingProbe {

  static final String LAUNCH =
      """
      variable=$1; format=$2; locale=$3; java=$4; cp=$5; shift 5
      value=$(printf "$format")
      printf 'raw='; printf %s "$value" | /usr/bin/cksum
      set -- "$variable=$value" "$java" -cp "$cp" "$@"
      [ "$variable" = PATH ] || set -- "PATH=/usr/bin:/bin" "$@"
      [ "$locale" = none ] || set -- "LANG=$locale" "$@"
      exec /usr/bin/env -i "$@"
      """;
  private static final Duration LIMIT = Duration.ofSeconds(10);

  private EncodingProbe() {
  }

  static void main(String[] arguments) throws IOException {
    Path directory = Path.of("")
        .toAbsolutePath();
    if (arguments[0].equals("variable")) {
      String name = arguments[1];
      Path decoded = Files.write(directory.resolve("decoded.bin"), System.getenv(name)
          .getBytes(Charset.forName(System.getProperty("sun.jnu.encoding"))));
      System.out.println("decoded=" + TestProcesses.run(List.of("/bin/sh", "-c", "/usr/bin/cksum < " + decoded))
          .output()
          .strip());
      List<String> command = List.of("/bin/sh", "-c", "printf %s \"$" + name + "\" | /usr/bin/cksum");
      System.out.println("handed wrapped=[" + outcome(() -> TestProcesses.start(command, directory, Map.of()), command)
          + "] plain=[" + outcome(() -> TestProcesses.startWithoutTheWrapper(command, directory, Map.of()), command) + "]");
      System.out.println("inherited wrapped=[" + checksum(TestProcesses.run(command)) + "] plain=["
          + outcome(() -> TestProcesses.startWithoutTheWrapper(command), command) + "]");
      return;
    }
    List<String> command = List.of(arguments[1]);
    System.out.println("search wrapped=[" + outcome(() -> TestProcesses.start(command, directory, Map.of()), command)
        + "] plain=[" + outcome(() -> TestProcesses.startWithoutTheWrapper(command, directory, Map.of()), command) + "]");
  }

  private static String checksum(SandboxExecResult result) {
    return "ran " + result.output()
        .strip();
  }

  private static String outcome(Callable<Process> start, List<String> command) {
    try {
      Process process = start.call();
      process.getOutputStream()
          .close();
      return checksum(TestProcesses.completed(process, LIMIT, command));
    } catch (IOException refused) {
      return "refused " + refused.getMessage()
          .replaceFirst("^.*(error: \\d+).*$", "$1");
    } catch (Exception unexpected) {
      return "threw " + unexpected.getClass()
          .getSimpleName();
    }
  }
}
