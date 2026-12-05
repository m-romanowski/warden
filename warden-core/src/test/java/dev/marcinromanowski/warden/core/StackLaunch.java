package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class StackLaunch {

  private static final String IPV4_STACK_ONLY = "java.net.preferIPv4Stack";
  private static final Pattern PROXY_STARTED = Pattern.compile("^proxy started port=(\\d+)$");
  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);

  private StackLaunch() {
  }

  public static void main(String[] arguments) throws IOException {
    new ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        .close();
    if (arguments.length > 1 && arguments[1].equals("clear")) {
      System.clearProperty(IPV4_STACK_ONLY);
    } else if (arguments.length > 1) {
      System.setProperty(IPV4_STACK_ONLY, arguments[1]);
    }
    Path root = Path.of(arguments[0]);
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    Path go = workspaceRoot.resolve("go");
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
            "/bin/sh", "-c",
            "P=${http_proxy##*:}; P=${P%%/*}; i=0; while [ ! -e '" + go + "' ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done;"
                + " code=$(curl -g -s -o /dev/null -m 3 --noproxy '*' -w '%{http_code}' \"http://[::1]:$P/\"); echo \"DIRECT [::1] $code\""
        )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the file the test writes once it tried the port", AccessKind.READ)
        .networkRule(NetworkRule.denyAll("nothing leaves"))
        .logFile(logFile.toFile())
        .build();
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(request)
    ) {
      System.out.println("launched " + diagnostics.stream()
          .map(PROXY_STARTED::matcher)
          .filter(Matcher::matches)
          .map(matcher -> matcher.group(1))
          .findFirst()
          .orElseThrow());
      System.out.flush();
      System.in.read();
      Files.writeString(go, "tried");
      process.waitFor(LAUNCH_TIMEOUT);
      Files.readString(logFile)
          .lines()
          .forEach(line -> System.out.println("child " + line));
    } catch (SandboxEstablishmentException refused) {
      System.out.println("refused " + refused.getMessage());
    }
  }
}
