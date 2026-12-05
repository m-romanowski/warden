package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.function.IntPredicate;

final class ArgumentWindowProbe {

  private static final Duration LIMIT = Duration.ofSeconds(20);

  private ArgumentWindowProbe() {
  }

  static void main(String[] arguments) {
    boolean run = arguments[0].equals("run");
    String program = arguments[1];
    Path directory = Path.of("")
        .toAbsolutePath();
    Charset encoding = Charset.forName(System.getProperty("sun.jnu.encoding"));
    int plain = largestAccepted(8 << 20, bytes -> ran(() -> TestProcesses.completed(TestProcesses.startWithoutTheWrapper(
        trueWith(program, bytes), directory, Map.of()), LIMIT, trueWith(program, bytes))));
    IntPredicate wrapped = bytes -> ran(() -> run ? TestProcesses.run(trueWith(program, bytes))
        : TestProcesses.completed(TestProcesses.start(trueWith(program, bytes), directory, Map.of()), LIMIT, trueWith(program,
            bytes)));
    int largest = largestAccepted(plain + 1, wrapped);
    System.out.println("window=" + (plain - largest));
    System.out.println("environment=" + System.getenv()
        .size() + " " + System.getenv()
        .entrySet()
        .stream()
        .mapToInt(variable -> bytesOf(variable.getKey() + "=" + variable.getValue(), encoding) + 1)
        .sum());
    System.out.println("wrapper=" + bytesOf(program, encoding) + " " + (run ? bytesOf(TestProcesses.inputFile(UUID.randomUUID())
        .toString(), encoding) : 1) + " " + bytesOf(run ? "environ" : "parentPathv", encoding) + " " + bytesOf(System.getenv("PATH"),
        encoding));
    System.out.println("beyond=" + (wrapped.test(largest + 1) ? "ran" : "refused"));
  }

  private static int bytesOf(String text, Charset encoding) {
    return text.getBytes(encoding).length;
  }

  private static int largestAccepted(int refusedAt, IntPredicate accepts) {
    int accepted = 0;
    int refused = refusedAt;
    while (refused - accepted > 1) {
      int middle = accepted + (refused - accepted) / 2;
      if (accepts.test(middle)) {
        accepted = middle;
      } else {
        refused = middle;
      }
    }
    return accepted;
  }

  private static List<String> trueWith(String program, int bytes) {
    List<String> command = new ArrayList<>(List.of(program));
    for (int written = 0; written < bytes; written += 100_000) {
      command.add("x".repeat(Math.min(100_000, bytes - written)));
    }
    return command;
  }

  private static boolean ran(Callable<SandboxExecResult> start) {
    try {
      return start.call()
          .exitCode() == 0;
    } catch (IOException refused) {
      return false;
    } catch (Exception unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }
}
