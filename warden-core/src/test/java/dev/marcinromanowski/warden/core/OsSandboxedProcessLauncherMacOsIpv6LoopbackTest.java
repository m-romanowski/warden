package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.StandardSocketOptions;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class OsSandboxedProcessLauncherMacOsIpv6LoopbackTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(20);
  private static final Duration EVERY_ADDRESS_TIMEOUT = Duration.ofSeconds(60);
  private static final Pattern PROXY_STARTED = Pattern.compile("^proxy started port=(\\d+)$");
  private static final int LISTEN_BACKLOG = 4;
  private static final int NOTHING_ACCEPTED_MILLIS = 500;
  private static final long PROXY_START_MILLIS = 20_000L;
  private static final long POLL_MILLIS = 50L;
  private static final int DIRECT_SECONDS = 5;
  private static final long STACK_LAUNCH_SECONDS = 60;
  private static final int HELD_CONNECT_MILLIS = 2_000;
  private static final String IPV6_REFUSAL = "Cannot hold the proxy's port on ::1, because this JVM cannot open an IPv6 socket there, "
      + "as when it was started with java.net.preferIPv4Stack=true";

  @Test
  void reachesTheProxyOnIpv6LoopbackAndNoOtherIpv6LoopbackPort(@TempDir Path tempDirParameter) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    InetAddress ipv6Loopback = InetAddress.getByName("::1");

    try (ServerSocket listener = new ServerSocket(0, LISTEN_BACKLOG, ipv6Loopback)) {
      try (
          Socket control = new Socket(ipv6Loopback, listener.getLocalPort());
          Socket accepted = listener.accept()
      ) {
        assertThat(accepted.getPort())
            .isEqualTo(control.getLocalPort());
      }
      SandboxLaunchRequest request = SandboxLaunchRequest.command(
          "/bin/sh", "-c",
          "echo \"URL:$http_proxy\"; curl -s -o /dev/null -m 3 -w 'PROXIED:%{http_code}\\n' http://denied.example/;"
              + " curl -g -s -o /dev/null -m 3 --noproxy '*' 'http://[::1]:" + listener.getLocalPort() + "/';"
              + " echo DIRECT_EXIT:$?"
      )
          .sandboxRoot(workspaceRoot)
          .logFile(logFile.toFile())
          .build();

      try (
          SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add, ipv6Loopback)
              .launch(request)
      ) {
        boolean finished = process.waitFor(LAUNCH_TIMEOUT);
        String output = Files.readString(logFile);
        int proxyPort = Integer.parseInt(proxyPort(diagnostics));
        assertThat(new LaunchCompletion(finished, output))
            .hasFieldOrPropertyWithValue("finished", true);
        assertThat(output.lines())
            .contains(
                "URL:http://[0:0:0:0:0:0:0:1]:" + proxyPort,
                "PROXIED:403",
                "DIRECT_EXIT:7"
            );
        assertThat(reusingListenerAt(proxyPort, InetAddress.getByName("127.0.0.1"), true, true))
            .isEmpty();
        assertThat(connectsWithin(InetAddress.getByName("127.0.0.1"), proxyPort))
            .isFalse();
        assertThat(diagnostics)
            .contains("HTTP GET http://denied.example/ decision=DENY");
      }
      listener.setSoTimeout(NOTHING_ACCEPTED_MILLIS);
      assertThatThrownBy(listener::accept)
          .isInstanceOf(SocketTimeoutException.class);
    }
  }

  @Test
  void listenerAtTheProxysPortOnAnyOtherLoopbackAddressReceivesNothingAndTheChildsAttemptThereDrops(@TempDir Path tempDirParameter)
      throws Exception {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    Path go = workspaceRoot.resolve("go");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<InetAddress> loopbacks = everyLoopbackAddress();
    List<String> urls = loopbacks.stream()
        .map(OsSandboxedProcessLauncherMacOsIpv6LoopbackTest::authority)
        .toList();
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "P=${http_proxy##*:}; P=${P%%/*}; i=0; while [ ! -e '" + go + "' ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done;"
            + " " + EveryAddressAttempts.concurrentCurls("DIRECT", urls, DIRECT_SECONDS)
    )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the file the test writes once it listens", AccessKind.READ)
        .logFile(logFile.toFile())
        .build();
    List<ServerSocket> listeners = new ArrayList<>();
    List<String> accepted = new ArrayList<>();
    String output;
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(request)
    ) {
      int port = Integer.parseInt(awaitProxyPort(diagnostics));
      for (InetAddress loopback : loopbacks) {
        listenerAt(port, loopback)
            .ifPresent(listeners::add);
      }
      Files.writeString(go, "listening");
      boolean finished = process.waitFor(EVERY_ADDRESS_TIMEOUT);
      output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
    } finally {
      for (ServerSocket listener : listeners) {
        accepted.addAll(whatReached(listener));
      }
    }

    assertThat(accepted)
        .isEmpty();
    String primary = authority(InetAddress.getLoopbackAddress());
    assertThat(EveryAddressAttempts.childAttempts(output)
        .stream()
        .map(attempt -> attempt.target() + (attempt.target()
            .equals(primary) ? " answered " + attempt.answered() : " dropped " + attempt.dropped()))
        .toList())
        .containsExactlyInAnyOrderElementsOf(urls.stream()
            .map(url -> url + (url.equals(primary) ? " answered true" : " dropped true"))
            .toList());
  }

  @ParameterizedTest(name = "SO_REUSEADDR {0}, SO_REUSEPORT {1}")
  @CsvSource({"false, false", "true, false", "false, true", "true, true"})
  void listenerAtTheProxysPortOnAnyAddressOffLoopbackBindsNothingAndTheChildsAttemptThereFails(
      boolean reuseAddress,
      boolean reusePort,
      @TempDir Path tempDirParameter
  ) throws Exception {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    final Path logFile = root.resolve("launch.log");
    final Path go = workspaceRoot.resolve("go");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<InetAddress> offLoopback = everyAddressOffLoopback();
    List<InetAddress> otherLoopback = everyLoopbackAddress();
    otherLoopback.remove(InetAddress.getLoopbackAddress());
    offLoopback.addAll(otherLoopback);
    String primary = authority(InetAddress.getLoopbackAddress());
    List<String> urls = new ArrayList<>(List.of(primary));
    offLoopback.forEach(address -> urls.add(authority(address)));
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "P=${http_proxy##*:}; P=${P%%/*}; i=0; while [ ! -e '" + go + "' ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done;"
            + " " + EveryAddressAttempts.concurrentCurls("DIRECT", urls, DIRECT_SECONDS)
    )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the file the test writes once it listens", AccessKind.READ)
        .logFile(logFile.toFile())
        .build();
    List<ServerSocket> listeners = new ArrayList<>();
    List<String> bound = new ArrayList<>();
    List<String> accepted = new ArrayList<>();
    String output;
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(request)
    ) {
      int port = Integer.parseInt(awaitProxyPort(diagnostics));
      for (InetAddress address : offLoopback) {
        Optional<ServerSocket> listener = reusingListenerAt(port, address, reuseAddress, reusePort);
        listener.ifPresent(listeners::add);
        listener.ifPresent(any -> bound.add(address.getHostAddress()));
      }
      Files.writeString(go, "listening");
      boolean finished = process.waitFor(EVERY_ADDRESS_TIMEOUT);
      output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
    } finally {
      for (ServerSocket listener : listeners) {
        accepted.addAll(whatReached(listener));
      }
    }

    assertThat(bound)
        .isEmpty();
    assertThat(accepted)
        .isEmpty();
    assertThat(EveryAddressAttempts.childAttempts(output)
        .stream()
        .map(attempt -> attempt.target() + (attempt.target()
            .equals(primary) ? " answered " + attempt.answered() : " never connected " + attempt.neverConnected()))
        .toList())
        .containsExactlyInAnyOrderElementsOf(urls.stream()
            .map(url -> url + (url.equals(primary) ? " answered true" : " never connected true"))
            .toList());
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a JVM started on the IPv4 stack whose property is cleared | -Djava.net.preferIPv4Stack=true | clear | refused",
      "a JVM started on both stacks | -Dstack.launch=plain | | held",
      "a JVM started on both stacks whose property is set true | -Dstack.launch=plain | true | held"
  })
  void refusesaRealLaunchWhoseJvmCannotOpenIpv6AtLoopbackAndHoldsIpv6LoopbackOtherwise(
      String name,
      String started,
      String changedLater,
      String expected,
      @TempDir Path tempDirParameter
  ) throws Exception {
    List<String> command = new ArrayList<>(List.of(
        ProcessHandle.current()
            .info()
            .command()
            .orElseThrow(), started, "--enable-native-access=ALL-UNNAMED", "-Djava.io.tmpdir=" + System.getProperty("java.io.tmpdir"),
        "-cp", System.getProperty("java.class.path"), StackLaunch.class.getName(), tempDirParameter.toRealPath()
            .toString()
    ));
    if (changedLater != null) {
      command.add(changedLater);
    }
    Process launch = TestProcesses.start(command);
    List<String> outcome = new ArrayList<>();
    try (BufferedReader output = new BufferedReader(new InputStreamReader(launch.getInputStream(), StandardCharsets.UTF_8))) {
      String first = output.lines()
          .filter(line -> line.startsWith("launched ") || line.startsWith("refused "))
          .findFirst()
          .orElse("nothing");
      if (first.startsWith("launched ")) {
        int port = Integer.parseInt(first.substring("launched ".length()));
        Optional<ServerSocket> listener = reusingListenerAt(port, InetAddress.ofLiteral("::1"), true, true);
        listener.ifPresent(bound -> outcome.add("a listener binds [::1]:P"));
        launch.getOutputStream()
            .write('\n');
        launch.getOutputStream()
            .flush();
        output.lines()
            .filter(line -> line.startsWith("child DIRECT "))
            .map(line -> line.endsWith(" 000") ? "held" : "the child's [::1]:P reached " + line)
            .forEach(outcome::add);
        if (listener.isPresent()) {
          outcome.addAll(whatReached(listener.get()));
        }
      } else {
        outcome.add(first);
      }
    } finally {
      if (!launch.waitFor(STACK_LAUNCH_SECONDS, TimeUnit.SECONDS)) {
        launch.destroyForcibly();
      }
    }

    assertThat(outcome)
        .containsExactly(expected.equals("held") ? "held" : "refused " + IPV6_REFUSAL);
  }

  private static Optional<ServerSocket> reusingListenerAt(int port, InetAddress address, boolean reuseAddress, boolean reusePort)
      throws IOException {
    ServerSocket socket = new ServerSocket();
    socket.setReuseAddress(reuseAddress);
    socket.setOption(StandardSocketOptions.SO_REUSEPORT, reusePort);
    try {
      socket.bind(new InetSocketAddress(address, port), LISTEN_BACKLOG);
      return Optional.of(socket);
    } catch (IOException held) {
      socket.close();
      return Optional.empty();
    }
  }

  private static boolean connectsWithin(InetAddress address, int port) throws IOException {
    try (Socket client = new Socket()) {
      client.connect(new InetSocketAddress(address, port), HELD_CONNECT_MILLIS);
      return true;
    } catch (ConnectException | SocketTimeoutException notConnected) {
      return false;
    }
  }

  private static List<InetAddress> everyAddressOffLoopback() throws SocketException {
    List<InetAddress> addresses = new ArrayList<>();
    for (NetworkInterface each : NetworkInterface.networkInterfaces()
        .toList()) {
      if (!each.isLoopback() && each.isUp()) {
        addresses.addAll(each.inetAddresses()
            .toList());
      }
    }
    return addresses;
  }

  private static Optional<ServerSocket> listenerAt(int port, InetAddress loopback) {
    try {
      return Optional.of(new ServerSocket(port, LISTEN_BACKLOG, loopback));
    } catch (IOException held) {
      return Optional.empty();
    }
  }

  private static List<String> whatReached(ServerSocket listener) throws IOException {
    try (listener) {
      listener.setSoTimeout(NOTHING_ACCEPTED_MILLIS);
      try (Socket reached = listener.accept()) {
        return List.of(listener.getLocalSocketAddress() + " accepted " + reached.getRemoteSocketAddress());
      } catch (SocketTimeoutException nothing) {
        return List.of();
      }
    }
  }

  private static List<InetAddress> everyLoopbackAddress() throws SocketException {
    List<InetAddress> addresses = new ArrayList<>();
    for (NetworkInterface each : NetworkInterface.networkInterfaces()
        .toList()) {
      if (each.isLoopback() && each.isUp()) {
        addresses.addAll(each.inetAddresses()
            .toList());
      }
    }
    return addresses;
  }

  private static String authority(InetAddress loopback) {
    String spelled = loopback.getHostAddress()
        .replace("%", "%25");
    return loopback instanceof Inet6Address ? "[" + spelled + "]" : spelled;
  }

  private static String awaitProxyPort(List<String> diagnostics) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PROXY_START_MILLIS);
    while (System.nanoTime() < deadline) {
      for (String line : diagnostics) {
        Matcher started = PROXY_STARTED.matcher(line);
        if (started.matches()) {
          return started.group(1);
        }
      }
      Thread.sleep(POLL_MILLIS);
    }
    return proxyPort(diagnostics);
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
