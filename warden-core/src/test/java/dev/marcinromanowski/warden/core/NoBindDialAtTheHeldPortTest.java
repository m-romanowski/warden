package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class NoBindDialAtTheHeldPortTest {

  private static final long WAIT_MILLIS = 20_000;
  private static final long POLL_MILLIS = 50;
  private static final int LANDED_SECONDS = 3;
  private static final long STEPPING_BOUND_MILLIS = 60_000L;
  private static final Duration CHILD_END = Duration.ofSeconds(30);
  private static final InetAddress IPV6_LOOPBACK = InetAddress.ofLiteral("::1");
  private static final String CHILD_CONNECT =
      """
      use strict; use warnings; use Socket qw(:all); use Fcntl; use IO::Select;
      $| = 1;
      my ($port, $go) = @ARGV;
      socket(my $s, AF_INET6, SOCK_STREAM, 0) or do { print "RESULT socket $!\\n"; exit 0 };
      fcntl($s, F_SETFL, fcntl($s, F_GETFL, 0) | O_NONBLOCK);
      connect($s, pack_sockaddr_in6($port, inet_pton(AF_INET6, "::1")));
      my ($local) = unpack_sockaddr_in6(getsockname($s));
      print "LOCAL $local\\n";
      for (1 .. 1200) { last if -e $go; select(undef, undef, undef, 0.1); }
      if (IO::Select->new($s)->can_write(0)) {
        my $error = unpack('i', getsockopt($s, SOL_SOCKET, SO_ERROR));
        print "RESULT " . ($error == 0 ? "connected" : "error $error") . "\\n";
      } else {
        print "RESULT pending\\n";
      }
      """;

  @ParameterizedTest
  @CsvSource({"true, false", "false, true", "true, true"})
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void neverHandsTheProxysPortToaHostSocketThatDialsTheChildWithoutBinding(boolean reuseAddress, boolean reusePort,
      @TempDir Path tempDirParameter) throws Exception {
    Path root = tempDirParameter.toRealPath();
    String control = specificHoldOnly(root, reuseAddress, reusePort);
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path script = Files.writeString(workspaceRoot.resolve("connect.pl"), CHILD_CONNECT);
    Path go = workspaceRoot.resolve("go");
    Path logFile = root.resolve("launch.log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c", "P=${http_proxy##*:}; P=${P%%/*}; /usr/bin/perl '" + script + "' $P '" + go + "'"
    )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the child's own script and the file the test writes", AccessKind.READ)
        .logFile(logFile.toFile())
        .build();
    String stepped;
    long steppedMillis;
    String output;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
        .launch(request)) {
      String local = awaitLine(logFile, "LOCAL ");
      int childPort = Integer.parseInt(local.substring("LOCAL ".length()));
      int proxyPort = proxyPort(diagnostics);
      long started = System.nanoTime();
      stepped = ForeignSockets.stepWithoutBinding(root, proxyPort, "::1", childPort, reuseAddress, reusePort, LANDED_SECONDS);
      steppedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
      Files.writeString(go, "go");
      awaitLine(logFile, "RESULT ");
      process.waitFor(CHILD_END);
      output = Files.readString(logFile);
    }
    String result = output.lines()
        .filter(line -> line.startsWith("RESULT "))
        .findFirst()
        .orElse("RESULT missing");
    System.out.println("NO-BIND-CHILD SO_REUSEADDR=" + reuseAddress + " SO_REUSEPORT=" + reusePort + " randomize_ports="
        + ForeignSockets.randomizedPorts() + " control " + control + ", at the child " + stepped + " in " + steppedMillis
        + " ms, child " + result);

    assertThat(control)
        .isEqualTo("STEP landed connected, pending connected");
    assertThat(stepped)
        .startsWith("STEP passed ");
    assertThat(steppedMillis)
        .isLessThan(STEPPING_BOUND_MILLIS);
    assertThat(result)
        .isIn("RESULT pending", "RESULT error 60", "RESULT error 61");
  }

  private static String specificHoldOnly(Path directory, boolean reuseAddress, boolean reusePort)
      throws IOException, InterruptedException {
    try (SocketChannel held = SocketChannel.open(StandardProtocolFamily.INET6);
        SocketChannel pending = SocketChannel.open(StandardProtocolFamily.INET6)) {
      held.bind(new InetSocketAddress(IPV6_LOOPBACK, 0));
      InetSocketAddress heldPortLocal = (InetSocketAddress) held.getLocalAddress();
      int heldPort = heldPortLocal.getPort();
      pending.bind(new InetSocketAddress(IPV6_LOOPBACK, 0));
      InetSocketAddress pendingPortLocal = (InetSocketAddress) pending.getLocalAddress();
      int pendingPort = pendingPortLocal.getPort();
      pending.configureBlocking(false);
      pending.connect(new InetSocketAddress(IPV6_LOOPBACK, heldPort));
      String stepped = ForeignSockets.stepWithoutBinding(directory, heldPort, "::1", pendingPort, reuseAddress, reusePort,
          LANDED_SECONDS);
      return stepped.replaceFirst(" attempt=\\d+", "") + ", pending " + SimultaneousOpens.finished(pending);
    }
  }

  private static String awaitLine(Path logFile, String prefix) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (System.nanoTime() < deadline) {
      if (Files.exists(logFile)) {
        Optional<String> line = Files.readString(logFile)
            .lines()
            .filter(each -> each.startsWith(prefix))
            .findFirst();
        if (line.isPresent()) {
          return line.get();
        }
      }
      Thread.sleep(POLL_MILLIS);
    }
    throw new IllegalStateException("the child never wrote " + prefix + ": " + (Files.exists(logFile) ? Files.readString(logFile) : ""));
  }

  private static int proxyPort(List<String> diagnostics) {
    return diagnostics.stream()
        .filter(line -> line.startsWith("proxy started port="))
        .map(line -> Integer.parseInt(line.substring("proxy started port=".length())))
        .findFirst()
        .orElseThrow();
  }
}
