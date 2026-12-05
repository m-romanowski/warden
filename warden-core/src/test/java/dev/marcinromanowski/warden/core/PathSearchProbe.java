package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

final class PathSearchProbe {

  private static final Duration LIMIT = Duration.ofSeconds(10);
  private static final Map<String, String> COMMAND_ENVIRONMENT = Map.of("PATH", "/nonexistent-warden-command-path");

  private PathSearchProbe() {
  }

  static void main(String[] names) {
    Path directory = Path.of("")
        .toAbsolutePath();
    for (int index = 0; index < names.length; index++) {
      List<String> command = List.of(names[index]);
      String wrapped = outcome(() -> TestProcesses.start(command, directory, COMMAND_ENVIRONMENT), command);
      String plain = outcome(() -> TestProcesses.startWithoutTheWrapper(command, directory, COMMAND_ENVIRONMENT), command);
      System.out.println("name-" + index + " wrapped=[" + shortened(wrapped, names[index]) + "] plain=["
          + shortened(plain, names[index]) + "]");
      String inheritedWrapped = ran(() -> TestProcesses.run(command));
      String inheritedPlain = outcome(() -> TestProcesses.startWithoutTheWrapper(command), command);
      System.out.println("inherited-" + index + " wrapped=[" + shortened(inheritedWrapped, names[index]) + "] plain=["
          + shortened(inheritedPlain, names[index]) + "]");
    }
  }

  private static String outcome(Callable<Process> start, List<String> command) {
    try {
      Process process = start.call();
      process.getOutputStream()
          .close();
      return "ran " + TestProcesses.completed(process, LIMIT, command)
          .output();
    } catch (IOException refused) {
      return "refused " + refused.getMessage();
    } catch (Exception unexpected) {
      return "threw " + unexpected.getClass()
          .getSimpleName();
    }
  }

  private static String ran(Callable<SandboxExecResult> run) {
    try {
      return "ran " + run.call()
          .output();
    } catch (IOException refused) {
      return "refused " + refused.getMessage();
    } catch (Exception unexpected) {
      return "threw " + unexpected.getClass()
          .getSimpleName();
    }
  }

  private static String shortened(String outcome, String name) {
    return name.length() > 40 ? outcome.replace(name, "<long name>") : outcome;
  }
}
