package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

final class LaunchdJob implements AutoCloseable {

  private static final Duration LAUNCHD_WAIT = Duration.ofSeconds(10);
  private static final String PROGRAM =
      """
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        if (argc < 4) return 64;
        pid_t owner = (pid_t)atoi(argv[1]);
        char staged[1024];
        snprintf(staged, sizeof staged, "%s.staged", argv[2]);
        FILE *file = fopen(staged, "w");
        if (!file) return 65;
        fprintf(file, "%d", getpid());
        fclose(file);
        rename(staged, argv[2]);
        for (int second = 0; second < 120 && kill(owner, 0) == 0; second++) {
          sleep(1);
        }
        execl("/bin/launchctl", "launchctl", "bootout", argv[3], (char *)0);
        return 66;
      }
      """;

  private final String target;
  private final Path pidFile;

  private LaunchdJob(String target, Path pidFile) {
    this.target = target;
    this.pidFile = pidFile;
  }

  static LaunchdJob started(Path scratch, String name) throws IOException {
    Path directory = Files.createDirectory(scratch.resolve("job"));
    Path program = ServiceRoutes.compile(directory, "job", PROGRAM);
    String domain = "gui/" + TestProcesses.run(List.of("/usr/bin/id", "-u"))
        .output()
        .strip();
    long owner = ProcessHandle.current()
        .pid();
    String label = "dev.warden.probe." + name + "." + owner;
    LaunchdJob job = new LaunchdJob(domain + "/" + label, directory.resolve("pid"));
    Path definition = Files.writeString(directory.resolve(label + ".plist"), definition(label, program, owner, job));
    try {
      SandboxExecResult started =
          TestProcesses.run(List.of("/bin/launchctl", "bootstrap", domain, definition.toString()));
      if (started.exitCode() != 0) {
        throw new IllegalStateException("launchd refused " + job.target + " with exit " + started.exitCode());
      }
      return job;
    } catch (IOException | RuntimeException | Error failed) {
      try {
        job.close();
      } catch (IOException | RuntimeException | Error left) {
        failed.addSuppressed(left);
      }
      throw failed;
    }
  }

  private static String definition(String label, Path program, long owner, LaunchdJob job) {
    return
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>Label</key><string>%s</string>
        <key>ProgramArguments</key><array><string>%s</string><string>%d</string><string>%s</string><string>%s</string>
        <string>%s</string></array>
        <key>EnvironmentVariables</key><dict><key>%s</key><string>%s</string></dict>
        <key>RunAtLoad</key><true/></dict></plist>
        """
            .formatted(label, program, owner, job.pidFile, job.target, ProcessInfoProbe.DECOY_ARGUMENT, ProcessInfoProbe.DECOY_NAME,
                DECOY);
  }

  String target() {
    return target;
  }

  long pid() throws IOException {
    long deadline = System.nanoTime() + LAUNCHD_WAIT.toNanos();
    while (!Files.exists(pidFile)) {
      if (System.nanoTime() - deadline >= 0) {
        throw new IllegalStateException(target + " wrote no pid");
      }
      ServiceRoutes.sleep(Duration.ofMillis(20));
    }
    return Long.parseLong(Files.readString(pidFile));
  }

  @Override
  public void close() throws IOException {
    TestProcesses.run(List.of("/bin/launchctl", "bootout", target));
    List<String> print = List.of("/bin/sh", "-c", "/bin/launchctl print " + target + " >/dev/null 2>&1; echo $?");
    long deadline = System.nanoTime() + LAUNCHD_WAIT.toNanos();
    while (TestProcesses.run(print)
        .output()
        .equals("0\n")) {
      if (System.nanoTime() - deadline >= 0) {
        throw new IllegalStateException(target + " outlived its removal");
      }
      ServiceRoutes.sleep(Duration.ofMillis(50));
    }
  }
}
