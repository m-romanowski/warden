package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class OsSandboxedProcessLauncherMacOsProxyEnvironmentTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(20);
  private static final Pattern PROXY_STARTED = Pattern.compile("^proxy started port=(\\d+)$");
  private static final int LISTEN_BACKLOG = 8;
  private static final Path HOMEBREW = Path.of("/opt/homebrew");
  private static final Path DEVELOPER_TOOLS = Path.of("/Library/Developer/CommandLineTools");
  private static final String GIT = DEVELOPER_TOOLS + "/usr/bin/git";
  private static final List<String> RESOLVED_ON_THE_WAY = List.of("/", "/opt", "/opt/homebrew");
  private static final String WGET = "/opt/homebrew/bin/wget";
  private static final String PYTHON = "/opt/homebrew/bin/python3";

  @Test
  void pointsBothSpellingsOfTheProxyVariablesAtTheProxy(@TempDir Path tempDirParameter) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/env")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      String proxy = valueOf(output, "HTTP_PROXY");
      URI proxyUri = URI.create(proxy);
      assertThat(output.lines())
          .contains(
              "HTTPS_PROXY=" + proxy,
              "http_proxy=" + proxy,
              "https_proxy=" + proxy
          );
      assertThat(proxyUri.getPort())
          .isEqualTo(Integer.parseInt(proxyPort(diagnostics)));
      assertThat(InetAddress.getByName(proxyUri.getHost()))
          .isEqualTo(InetAddress.getLoopbackAddress());
    }
  }

  @Test
  void everyMeasuredClientSendsTheLoopbackNamesToTheProxyWhichRefusesThem(@TempDir Path tempDirParameter)
      throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> reached = new CopyOnWriteArrayList<>();
    try (ServerSocket listener = new ServerSocket(0, LISTEN_BACKLOG, InetAddress.getByName("127.0.0.1"))) {
      Thread recorder = new Thread(() -> recordConnections(listener, reached), "loopback-listener");
      recorder.setDaemon(true);
      recorder.start();
      String own = "http://localhost:" + listener.getLocalPort() + "/";
      String script = "env | grep -ic '^no_proxy='; curl -s -o /dev/null -m 5 " + own + "curl;"
          + " " + WGET + " -q -O /dev/null -T 5 -t 1 " + own + "wget;"
          + " GIT_TERMINAL_PROMPT=0 " + GIT + " ls-remote " + own + "git >/dev/null 2>&1;"
          + " " + PYTHON + " -I -c 'import urllib.request as u\ntry:\n  u.urlopen(\"" + own + "urllib\", timeout=5)\n"
          + "except Exception:\n  pass'; echo DONE";
      SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
          .sandboxRoot(workspaceRoot)
          .workingDirectory(workspaceRoot.toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(HOMEBREW), "wget and python", AccessKind.READ, AccessKind.EXECUTE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(DEVELOPER_TOOLS), "git", AccessKind.READ, AccessKind.EXECUTE))
          .networkRule(NetworkRule.allowHost("*", "every host"))
          .environment("HOME", workspaceRoot.toString())
          .logFile(logFile.toFile());
      RESOLVED_ON_THE_WAY.forEach(path -> builder.filesystemRule(
          FilesystemRule.allow(RulePath.literal(Path.of(path)), "the clients resolve their own path", AccessKind.READ)
      ));
      for (Path parent = workspaceRoot; parent != null; parent = parent.getParent()) {
        builder.filesystemRule(FilesystemRule.allow(RulePath.literal(parent), "git reads its working directory", AccessKind.READ));
      }
      SandboxLaunchRequest request = builder.build();

      try (
          SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
              .launch(request)
      ) {
        boolean finished = process.waitFor(LAUNCH_TIMEOUT);
        String output = Files.readString(logFile);
        assertThat(new LaunchCompletion(finished, output))
            .hasFieldOrPropertyWithValue("finished", true);
        assertThat(output.lines())
            .containsSubsequence("0", "DONE");
      }
    }

    assertThat(reached)
        .isEmpty();
    for (String client : List.of("curl", "wget", "git", "urllib")) {
      assertThat(diagnostics)
          .anyMatch(line -> line.startsWith("HTTP GET http://localhost:") && line.contains("/" + client)
              && line.contains(" refused=private-or-local-address "));
    }
  }

  private static void recordConnections(ServerSocket listener, List<String> reached) {
    while (!listener.isClosed()) {
      try (Socket connection = listener.accept()) {
        reached.add(connection.getRemoteSocketAddress()
            .toString());
      } catch (IOException closed) {
        return;
      }
    }
  }

  private static String valueOf(String environment, String name) {
    return environment.lines()
        .filter(line -> line.startsWith(name + "="))
        .map(line -> line.substring(name.length() + 1))
        .findFirst()
        .orElseThrow();
  }

  private static String proxyPort(List<String> diagnostics) {
    return diagnostics.stream()
        .map(PROXY_STARTED::matcher)
        .filter(Matcher::matches)
        .map(matcher -> matcher.group(1))
        .findFirst()
        .orElseThrow();
  }
}
