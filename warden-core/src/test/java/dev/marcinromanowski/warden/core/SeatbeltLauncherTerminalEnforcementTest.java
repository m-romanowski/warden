package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltLauncherTerminalEnforcementTest {

  private static final String INJECT_ON_THE_CONTROLLING_TERMINAL =
      """
      #include <errno.h>
      #include <fcntl.h>
      #include <stdio.h>
      #include <string.h>
      #include <sys/ioctl.h>
      #include <unistd.h>

      int main(void) {
        char keystroke = '\\n';
        int terminal = open("/dev/tty", O_RDWR);
        if (terminal < 0) {
          printf("open=%s\\n", strerror(errno));
          return 0;
        }
        printf("open=granted\\n");
        if (ioctl(terminal, TIOCSTI, &keystroke) < 0) {
          printf("tiocsti=%s\\n", errno == EPERM ? "EPERM" : strerror(errno));
          return 0;
        }
        printf("tiocsti=granted\\n");
        return 0;
      }
      """;

  @Test
  void keystrokeInjectionOnTheLaunchersTerminalGetsEperm(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path probe = ServiceRoutes.compile(root, "inject", INJECT_ON_THE_CONTROLLING_TERMINAL);

    SandboxExecResult outside = PseudoTerminal.run(scratch, List.of(probe.toString()));
    SandboxExecResult launcher = PseudoTerminal.run(scratch, List.of(
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(),
        "--enable-native-access=ALL-UNNAMED",
        "-cp",
        System.getProperty("java.class.path"),
        LauncherTerminalProbe.class.getName(),
        scratch.toString(),
        probe.toString()
    ));

    assertThat(outside.output())
        .contains("open=granted", "tiocsti=granted");
    assertThat(launcher.output())
        .contains("launcher done");
    assertThat(Files.readString(scratch.resolve("root.log")))
        .isEqualTo("open=Operation not permitted\n");
  }
}
