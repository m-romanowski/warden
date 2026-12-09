package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadTerminalEnforcementTest {

  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final int RUNS = 3;
  private static final int SHELL_EXIT = 7;
  private static final String SOURCE =
      """
      #define _GNU_SOURCE
      #include <errno.h>
      #include <fcntl.h>
      #include <poll.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/ioctl.h>
      #include <sys/wait.h>
      #include <termios.h>
      #include <unistd.h>

      static int failed(const char *what) {
        printf("%s errno %d\\n", what, errno);
        return 1;
      }

      static int until(int master, const char *wanted, char *seen, size_t size) {
        size_t have = strlen(seen);
        while (!strstr(seen, wanted)) {
          struct pollfd readable = {master, POLLIN, 0};
          if (poll(&readable, 1, 10000) != 1) {
            return 0;
          }
          ssize_t got = read(master, seen + have, size - 1 - have);
          if (got <= 0) {
            return 0;
          }
          have += (size_t) got;
          seen[have] = 0;
        }
        return 1;
      }

      int main(void) {
        int master = posix_openpt(O_RDWR | O_NOCTTY);
        if (master < 0 || grantpt(master) || unlockpt(master)) {
          return failed("open");
        }
        char *name = ptsname(master);
        struct winsize size = {33, 101, 0, 0};
        if (!name || ioctl(master, TIOCSWINSZ, &size)) {
          return failed("size");
        }
        pid_t child = fork();
        if (child == 0) {
          setsid();
          int slave = open(name, O_RDWR);
          if (slave < 0) {
            _exit(90);
          }
          dup2(slave, 0);
          dup2(slave, 1);
          dup2(slave, 2);
          execl("/bin/sh", "sh", "-c",
                "echo size $(/usr/bin/stty size); echo terminal $(/usr/bin/tty); trap 'echo interrupted' INT; read line;"
                " echo \\"heard $line\\"; kill -INT $$; exit 7", (char *) 0);
          _exit(91);
        }
        static char seen[8192];
        int sized = until(master, "terminal /dev/pts/", seen, sizeof seen);
        if (write(master, "hello terminal\\n", 15) != 15) {
          return failed("write");
        }
        int heard = until(master, "heard hello terminal", seen, sizeof seen);
        int echoed = strstr(seen, "hello terminal\\r\\n") != 0;
        int interrupted = until(master, "interrupted", seen, sizeof seen);
        int status = 0;
        waitpid(child, &status, 0);
        printf("sized %d reported %d heard %d echoed %d interrupted %d exit %d\\n", sized, strstr(seen, "size 33 101") != 0, heard,
               echoed, interrupted, WEXITSTATUS(status));
        return 0;
      }
      """;

  @TempDir
  private Path scratch;

  @Test
  void payloadOpensTerminalOfItsOwnWhoseShellReadsItsSizeEchoesItsInputAndTakesSignal() throws Exception {
    for (int run = 0; run < RUNS; run++) {
      Path root = Files.createDirectories(scratch.resolve("terminal-" + run))
          .toRealPath();
      Path program = ServiceRoutes.compile(root, "terminal", SOURCE);
      Path log = root.resolveSibling(root.getFileName() + ".log");
      Optional<Integer> exit;
      try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost())
          .launch(SandboxLaunchRequest.command(program.toString())
              .sandboxRoot(root)
              .workingDirectory(root.toFile())
              .logFile(log.toFile())
              .allowOwnPtyReadingUsersTerminals(true)
              .allowFilesystem(RulePath.tree(root), "the program", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE)
              .allowFilesystem(RulePath.tree(Path.of("/dev")), "a terminal of its own", AccessKind.READ, AccessKind.WRITE)
              .build())) {
        process.waitFor(END_LIMIT);
        exit = process.exitCode();
      }
      List<String> printed = Files.readAllLines(log);
      System.out.println("OBSERVED exit " + exit + " " + printed);

      assertThat(printed)
          .containsExactly("sized 1 reported 1 heard 1 echoed 1 interrupted 1 exit " + SHELL_EXIT);
      assertThat(exit)
          .contains(0);
    }
  }
}
