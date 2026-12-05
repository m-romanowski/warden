package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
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
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class WildcardListenerAtTheHeldPortTest {

  private static final long IDLE_TIMEOUT_MILLIS = 30_000L;
  private static final int CONNECT_MILLIS = 2_000;
  private static final Duration HOST_BOUND = Duration.ofSeconds(3);
  private static final int CHILD_CONNECT_SECONDS = 5;
  private static final long PROXY_START_MILLIS = 20_000L;
  private static final long ROUND_MILLIS = 120_000L;
  private static final long POLL_MILLIS = 50L;
  private static final Duration CHILD_END = Duration.ofSeconds(30);
  private static final Pattern PROXY_STARTED = Pattern.compile("^proxy started port=(\\d+)$");
  private static final String INET = "inet";
  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final String INET6 = "inet6";
  private static final String MAPPED = "mapped";
  private static final String HELD_REFUSAL = " BIND-FAILED Address already in use";
  private static final List<String> VARIANTS = variants();
  private static final String LISTENER =
      """
      use strict; use warnings; use Socket qw(:all); use IO::Select;
      $| = 1;
      my ($family, $v6only, $reuseAddress, $reusePort, $port) = @ARGV;
      my $domain = $family eq 'inet' ? AF_INET : AF_INET6;
      socket(my $s, $domain, SOCK_STREAM, 0) or do { print "SETUP-FAILED socket $!\\n"; exit 0 };
      if ($domain == AF_INET6) {
        setsockopt($s, IPPROTO_IPV6, IPV6_V6ONLY, pack('i', $v6only)) or do { print "SETUP-FAILED v6only $!\\n"; exit 0 };
      }
      setsockopt($s, SOL_SOCKET, SO_REUSEADDR, pack('i', $reuseAddress)) or do { print "SETUP-FAILED reuseaddr $!\\n"; exit 0 };
      setsockopt($s, SOL_SOCKET, SO_REUSEPORT, pack('i', $reusePort)) or do { print "SETUP-FAILED reuseport $!\\n"; exit 0 };
      my $any = $family eq 'mapped' ? pack_sockaddr_in6($port, inet_pton(AF_INET6, '::ffff:0.0.0.0'))
        : $domain == AF_INET6 ? pack_sockaddr_in6($port, IN6ADDR_ANY) : pack_sockaddr_in($port, INADDR_ANY);
      bind($s, $any) or do { print "BIND-FAILED $!\\n"; exit 0 };
      listen($s, 64) or do { print "LISTEN-FAILED $!\\n"; exit 0 };
      print "BOUND\\n";
      my $go = <STDIN>;
      my $select = IO::Select->new($s);
      my $count = 0;
      while ($select->can_read(0.5)) {
        my $peer = accept(my $c, $s) or last;
        my ($err, $host, $service) = getnameinfo($peer, NI_NUMERICHOST | NI_NUMERICSERV);
        print "ACCEPTED $host $service\\n";
        close($c);
        $count++;
      }
      print "ACCEPTED-COUNT $count\\n";
      """;

  @Test
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void receivesNothingAtTheProxysPortWhenTheHostConnectsToEveryAddressAfterTheStart(@TempDir Path tempDirParameter)
      throws Exception {
    Path script = Files.writeString(tempDirParameter.resolve("listener.pl"), LISTENER);
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<InetAddress> every = everyBindableAddress();
    List<String> controls = new ArrayList<>();
    List<String> boundAtThePort = new ArrayList<>();
    List<String> reached = new ArrayList<>();
    List<String> primaryOutcomes = new ArrayList<>();
    try (SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(primary, EVERY_HOST, Optional.empty(), "wildcard",
        line -> Thread.onSpinWait(), NowhereResolver.resolver(), SandboxProxyServer.newServer())) {
      int port = proxy.port();
      List<InetSocketAddress> targets = new ArrayList<>(List.of(new InetSocketAddress(primary, port)));
      every.stream()
          .filter(address -> !address.equals(primary))
          .forEach(address -> targets.add(new InetSocketAddress(address, port)));
      for (String variant : VARIANTS) {
        controls.add(variant + " " + positiveControl(script, variant));
        Process listener = startListener(script, variant, port);
        try (BufferedReader output = reader(listener)) {
          String bind = output.readLine();
          boundAtThePort.add(variant + " " + bind);
          try (HostAttempts attempts = EveryAddressAttempts.connectAll(targets, HOST_BOUND)) {
            primaryOutcomes.add(variant + " primary " + attempts.outcomes()
                .getFirst());
            if ("BOUND".equals(bind)) {
              reached.addAll(drain(listener, output, variant));
            }
          }
        } finally {
          listener.destroyForcibly();
        }
      }
    }
    print("host", controls, boundAtThePort, reached);
    primaryOutcomes.forEach(line -> System.out.println("WILDCARD host " + line));

    assertThat(controls)
        .allMatch(line -> line.endsWith(" accepted"));
    assertThat(primaryOutcomes)
        .isNotEmpty()
        .allMatch(line -> line.contains(" primary " + EveryAddressAttempts.CONNECTED + " "));
    assertThat(boundAtThePort)
        .hasSize(VARIANTS.size())
        .allMatch(line -> line.endsWith(HELD_REFUSAL));
    assertThat(reached)
        .isEmpty();
  }

  @Test
  @Timeout(value = 600, unit = TimeUnit.SECONDS)
  void makesTheHoldTakeAnotherPortWhenItWasListeningAtThePortFirstAndReceivesNothing(@TempDir Path tempDirParameter) throws Exception {
    Path script = Files.writeString(tempDirParameter.resolve("listener.pl"), LISTENER);
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<InetAddress> every = everyBindableAddress();
    List<String> outcomes = new ArrayList<>();
    List<String> reached = new ArrayList<>();
    for (String variant : VARIANTS) {
      int port = ForeignSockets.freePort();
      Process listener = startListener(script, variant, port);
      try (BufferedReader output = reader(listener)) {
        String bind = output.readLine();
        if (!"BOUND".equals(bind)) {
          outcomes.add(variant + " listener " + bind);
          continue;
        }
        try (ProxyPortHold held = ProxyPortHold.open(SandboxProxyServer.newServer(), primary,
            ProxyPortHold.otherLoopbackAddresses(primary), ProxyPortHold.offLoopbackAddresses(), SandboxProxyServer.connectionFactory(),
            IDLE_TIMEOUT_MILLIS, attempt -> attempt == 0 ? port : 0)) {
          int taken = held.listening()
              .getFirst()
              .getLocalPort();
          outcomes.add(variant + (taken == port ? " held beside the listener" : " held another port"));
          try (HostAttempts attempts = EveryAddressAttempts.connectAll(every.stream()
              .map(address -> new InetSocketAddress(address, taken))
              .toList(), HOST_BOUND)) {
            reached.addAll(drain(listener, output, variant));
          }
          held.listening()
              .forEach(ServerConnector::close);
        } catch (SandboxEstablishmentException refused) {
          outcomes.add(variant + " hold refused " + refused.getMessage());
        }
      } finally {
        listener.destroyForcibly();
      }
    }
    outcomes.forEach(line -> System.out.println("WILDCARD before " + line));
    reached.forEach(line -> System.out.println("WILDCARD before reached " + line));

    assertThat(outcomes)
        .hasSize(VARIANTS.size())
        .allMatch(line -> line.endsWith(" held another port"));
    assertThat(reached)
        .isEmpty();
  }

  @Test
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void receivesNothingAtTheProxysPortWhenaSandboxedChildConnectsToEveryAddress(@TempDir Path tempDirParameter)
      throws Exception {
    Path root = tempDirParameter.toRealPath();
    Path script = Files.writeString(root.resolve("listener.pl"), LISTENER);
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> targets = new ArrayList<>(everyBindableAddress()
        .stream()
        .map(WildcardListenerAtTheHeldPortTest::authority)
        .toList());
    targets.addAll(HeldAddressConnectOutcomeTest.spellingsMappedOntoHeldAddresses());
    String primary = authority(InetAddress.getLoopbackAddress());
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "P=${http_proxy##*:}; P=${P%%/*}; r=0; while [ $r -lt " + VARIANTS.size() + " ]; do"
            + " i=0; while [ ! -e '" + workspaceRoot + "/go-'$r ] && [ $i -lt 1200 ]; do sleep 0.1; i=$((i + 1)); done;"
            + " " + EveryAddressAttempts.concurrentCurls("CHILD-$r", targets, CHILD_CONNECT_SECONDS) + "; echo \"ROUND $r\";"
            + " r=$((r + 1)); done"
    )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the files the test writes for each round", AccessKind.READ)
        .logFile(logFile.toFile())
        .build();
    List<String> controls = new ArrayList<>();
    List<String> boundAtThePort = new ArrayList<>();
    List<String> reached = new ArrayList<>();
    List<String> primaryAnswered = new ArrayList<>();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
        .launch(request)) {
      int port = Integer.parseInt(awaitProxyPort(diagnostics));
      for (int round = 0; round < VARIANTS.size(); round++) {
        String variant = VARIANTS.get(round);
        controls.add(variant + " " + positiveControl(script, variant));
        Process listener = startListener(script, variant, port);
        try (BufferedReader output = reader(listener)) {
          String bind = output.readLine();
          boundAtThePort.add(variant + " " + bind);
          Files.writeString(workspaceRoot.resolve("go-" + round), "go");
          awaitRound(logFile, round);
          if ("BOUND".equals(bind)) {
            reached.addAll(drain(listener, output, variant));
          }
        } finally {
          listener.destroyForcibly();
        }
        primaryAnswered.add(variant + " primary answered " + childAnswered(logFile, round, primary));
      }
      process.waitFor(CHILD_END);
    }
    Files.readString(logFile)
        .lines()
        .forEach(line -> System.out.println("WILDCARD child " + line));
    print("child", controls, boundAtThePort, reached);

    assertThat(controls)
        .allMatch(line -> line.endsWith(" accepted"));
    assertThat(primaryAnswered)
        .allMatch(line -> line.endsWith(" answered true"));
    assertThat(boundAtThePort)
        .hasSize(VARIANTS.size())
        .allMatch(line -> line.endsWith(HELD_REFUSAL));
    assertThat(reached)
        .isEmpty();
  }

  private static List<String> variants() {
    List<String> variants = new ArrayList<>();
    for (String family : List.of(INET, INET6, MAPPED)) {
      for (int v6only : family.equals(INET6) ? new int[] {0, 1} : new int[] {0}) {
        for (int reuseAddress = 0; reuseAddress <= 1; reuseAddress++) {
          for (int reusePort = 0; reusePort <= 1; reusePort++) {
            variants.add(family + " V6ONLY=" + v6only + " SO_REUSEADDR=" + reuseAddress + " SO_REUSEPORT=" + reusePort);
          }
        }
      }
    }
    return List.copyOf(variants);
  }

  private static String positiveControl(Path script, String variant) throws IOException, InterruptedException {
    int port = ForeignSockets.freePort();
    Process listener = startListener(script, variant, port);
    try (BufferedReader output = reader(listener)) {
      String bind = output.readLine();
      if (!"BOUND".equals(bind)) {
        return "control " + bind;
      }
      InetAddress target = variant.startsWith(INET + " ") || variant.contains("V6ONLY=0")
          ? InetAddress.ofLiteral("127.0.0.1") : InetAddress.ofLiteral("::1");
      List<Socket> clients = new ArrayList<>();
      connectQuietly(target, port, clients);
      List<String> accepted = drain(listener, output, variant);
      for (Socket client : clients) {
        client.close();
      }
      return accepted.isEmpty() ? "control reached nothing" : "accepted";
    } finally {
      listener.destroyForcibly();
    }
  }

  private static Process startListener(Path script, String variant, int port) throws IOException {
    String[] fields = variant.split(" ");
    List<String> command = List.of("/usr/bin/perl", script.toString(), fields[0], value(fields[1]), value(fields[2]),
        value(fields[3]), String.valueOf(port));
    return TestProcesses.start(command);
  }

  private static String value(String field) {
    return field.substring(field.indexOf('=') + 1);
  }

  private static BufferedReader reader(Process listener) {
    return new BufferedReader(new InputStreamReader(listener.getInputStream(), StandardCharsets.UTF_8));
  }

  private static List<String> drain(Process listener, BufferedReader output, String variant) throws IOException {
    OutputStream input = listener.getOutputStream();
    input.write('\n');
    input.flush();
    List<String> accepted = new ArrayList<>();
    String line;
    while ((line = output.readLine()) != null && !line.startsWith("ACCEPTED-COUNT")) {
      if (line.startsWith("ACCEPTED ")) {
        accepted.add(variant + " " + line);
      }
    }
    return accepted;
  }

  private static void connectQuietly(InetAddress address, int port, List<Socket> clients) throws IOException {
    Socket client = new Socket();
    try {
      client.connect(new InetSocketAddress(address, port), CONNECT_MILLIS);
      clients.add(client);
    } catch (IOException notConnected) {
      client.close();
    }
  }

  private static void awaitRound(Path logFile, int round) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ROUND_MILLIS);
    while (System.nanoTime() < deadline && Files.readString(logFile)
        .lines()
        .noneMatch(line -> line.equals("ROUND " + round))) {
      Thread.sleep(POLL_MILLIS);
    }
  }

  private static boolean childAnswered(Path logFile, int round, String target) throws IOException {
    return EveryAddressAttempts.childAttempts(Files.readString(logFile))
        .stream()
        .anyMatch(attempt -> attempt.prefix()
            .equals("CHILD-" + round) && attempt.target()
            .equals(target) && attempt.answered());
  }

  private static void print(String side, List<String> controls, List<String> bound, List<String> reached) {
    controls.forEach(line -> System.out.println("WILDCARD " + side + " control " + line));
    bound.forEach(line -> System.out.println("WILDCARD " + side + " at the port " + line));
    reached.forEach(line -> System.out.println("WILDCARD " + side + " reached " + line));
  }

  private static List<InetAddress> everyBindableAddress() throws IOException {
    List<InetAddress> every = new ArrayList<>();
    for (NetworkInterface each : NetworkInterface.networkInterfaces()
        .toList()) {
      if (each.isUp()) {
        for (InetAddress address : each.inetAddresses()
            .toList()) {
          if (bindsAtAll(address)) {
            every.add(address);
          }
        }
      }
    }
    return every;
  }

  private static boolean bindsAtAll(InetAddress address) {
    try (ServerSocket probe = new ServerSocket()) {
      probe.bind(new InetSocketAddress(address, 0));
      return true;
    } catch (IOException unbindable) {
      return false;
    }
  }

  private static String authority(InetAddress address) {
    String spelled = address.getHostAddress()
        .replace("%", "%25");
    return address instanceof Inet6Address ? "[" + spelled + "]" : spelled;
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
    throw new IllegalStateException("the proxy never started: " + diagnostics);
  }
}
