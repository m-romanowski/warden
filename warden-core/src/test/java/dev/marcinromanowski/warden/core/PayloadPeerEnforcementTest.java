package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadPeerEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(30);
  private static final String OK = "ok";
  private static final String REFUSED = "EACCES";
  private static final Map<String, String> UNDER_THE_LABEL_OF_THREE_NAMES = Map.ofEntries(
      Map.entry("exists-child", OK),
      Map.entry("cont-child", OK),
      Map.entry("term-child", OK),
      Map.entry("ptrace-child", REFUSED),
      Map.entry("exists-init", OK),
      Map.entry("cont-init", REFUSED),
      Map.entry("read-environ-of-parent", REFUSED),
      Map.entry("unix-pair", OK),
      Map.entry("unix-pair-write", OK),
      Map.entry("unix-abstract-listen", OK),
      Map.entry("unix-abstract-connect", OK),
      Map.entry("unix-path-listen", OK),
      Map.entry("unix-path-connect", OK),
      Map.entry("unix-connect-to-the-proxy", OK)
  );
  private static final String PEER_CALLS =
      """
      #define _GNU_SOURCE
      #include <errno.h>
      #include <fcntl.h>
      #include <signal.h>
      #include <stddef.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/ptrace.h>
      #include <sys/socket.h>
      #include <sys/un.h>
      #include <sys/wait.h>
      #include <unistd.h>

      static void say(const char *call, long result) {
        printf("%s=%s\\n", call, result >= 0 ? "ok" : strerrorname_np(errno));
        fflush(stdout);
      }

      static pid_t child(void) {
        pid_t made = fork();
        if (made == 0) {
          alarm(5);
          pause();
          _exit(0);
        }
        return made;
      }

      static long unix_socket(const char *name, socklen_t length, int listens) {
        struct sockaddr_un address = {.sun_family = AF_UNIX};
        memcpy(address.sun_path, name, length);
        socklen_t size = offsetof(struct sockaddr_un, sun_path) + length;
        int made = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listens && bind(made, (struct sockaddr *) &address, size) == 0) {
          return listen(made, 1);
        }
        return listens ? -1 : connect(made, (struct sockaddr *) &address, size);
      }

      int main(void) {
        pid_t own = child();
        char byte;
        int pair[2];
        say("exists-child", kill(own, 0));
        say("cont-child", kill(own, SIGCONT));
        say("exists-init", kill(1, 0));
        say("cont-init", kill(1, SIGCONT));
        long seized = ptrace(PTRACE_SEIZE, own, 0, 0);
        say("ptrace-child", seized);
        if (seized == 0) {
          ptrace(PTRACE_INTERRUPT, own, 0, 0);
          waitpid(own, NULL, 0);
          ptrace(PTRACE_DETACH, own, 0, 0);
        }
        say("term-child", kill(own, SIGTERM));
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/environ", (int) getppid());
        int parent = open(path, O_RDONLY);
        say("read-environ-of-parent", parent < 0 ? -1 : read(parent, &byte, 1));
        say("unix-pair", socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
        say("unix-pair-write", write(pair[0], "x", 1));
        say("unix-abstract-listen", unix_socket("\\0warden-peer-calls", 18, 1));
        say("unix-abstract-connect", unix_socket("\\0warden-peer-calls", 18, 0));
        say("unix-path-listen", unix_socket("peer.sock", 10, 1));
        say("unix-path-connect", unix_socket("peer.sock", 10, 0));
        const char *proxy = "/tmp/warden-sandbox-bridge/proxy.sock";
        say("unix-connect-to-the-proxy", unix_socket(proxy, strlen(proxy) + 1, 0));
        waitpid(own, NULL, 0);
        return 0;
      }
      """;

  @TempDir
  private Path raw;

  @Test
  void everyPeerAnswersaPayloadAsItDidWhenItsLabelHeldThreeNames() throws IOException {
    Path root = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path program = ServiceRoutes.compile(root, "peer-calls", PEER_CALLS);
    Path log = root.resolveSibling("peers.log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command(program.toString())
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(log.toFile())
        .allowFilesystem(RulePath.tree(root), "granted", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE)
        .build();

    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), _ -> {})
        .launch(request)) {
      process.waitFor(LIMIT);
    }

    Map<String, String> answers = new TreeMap<>();
    for (String line : Files.readAllLines(log)) {
      String[] answer = line.split("=", 2);
      answers.put(answer[0], answer[1]);
    }
    System.out.println("OBSERVED peers " + answers);

    assertThat(answers)
        .isEqualTo(UNDER_THE_LABEL_OF_THREE_NAMES);
  }
}
