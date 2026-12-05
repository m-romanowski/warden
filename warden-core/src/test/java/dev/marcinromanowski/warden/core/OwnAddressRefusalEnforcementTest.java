package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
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
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@Tag("own-address-setup")
@EnabledOnOs(OS.LINUX)
class OwnAddressRefusalEnforcementTest {

  static final Path NETNS_LOG = Path.of("/tmp/ownaddr-netns-listener.log");
  static final int NETNS_PORT = 18080;
  static final String SETUP = "the own-address setup of this row (scripts/own-address-setup.sh, its table-100 rule from"
      + " scripts/own-address-rule.sh)";
  private static final InetAddress SETUP_MARKER = InetAddress.ofLiteral("192.0.2.10");
  private static final String TABLE_100_RULE = "to 203.0.113.200 lookup 100";
  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(60);
  private static final String NO_CONTENT = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

  private final List<String> received = new CopyOnWriteArrayList<>();
  private ServerSocket listener;
  private Thread accepting;

  @BeforeEach
  void listenOnEveryAddress() throws IOException {
    assumeTrue(NetworkInterface.getByInetAddress(SETUP_MARKER) != null, SETUP + " is absent");
    listener = new ServerSocket();
    listener.bind(new InetSocketAddress(InetAddress.ofLiteral("::"), 0));
    accepting = Thread.ofPlatform()
        .daemon()
        .start(this::accept);
  }

  @AfterEach
  void stopListening() throws IOException, InterruptedException {
    if (listener != null) {
      listener.close();
      accepting.join(Duration.ofSeconds(5));
    }
  }

  @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
  @ValueSource(strings = {"192.0.2.10", "2001:db8::10", "198.51.100.7", "2001:db8:1::7", "192.0.2.20"})
  void refusesaTargetTheKernelDeliversToThisMachine(String target, @TempDir Path scratch) throws IOException {
    InetAddress address = InetAddress.ofLiteral(target);
    requireTheHostListenerAnswersDirectly(address);

    OwnAddressLeg leg = launch(scratch, address, listener.getLocalPort());
    leg.print(target);

    assertRefused(leg, OwnAddressCheckRefusal.OWN_ADDRESS, address);
    assertThat(received)
        .isEmpty();
  }

  @Test
  void refusesAnOnLinkNeighbourInsideaGlobalPrefixOfThisMachine(@TempDir Path scratch) throws IOException {
    InetAddress neighbour = InetAddress.ofLiteral("203.0.113.2");
    requireTheNetnsListenerAnswersDirectly(neighbour);
    long mark = Files.size(NETNS_LOG);

    OwnAddressLeg leg = launch(scratch, neighbour, NETNS_PORT);
    leg.print("203.0.113.2");

    assertRefused(leg, OwnAddressCheckRefusal.ON_LINK_ADDRESS, neighbour);
    assertThat(netnsLinesSince(mark))
        .isEmpty();
  }

  @Test
  void passesaTargetRoutedBeyondEveryPrefixOfThisMachine(@TempDir Path scratch) throws IOException {
    InetAddress routed = InetAddress.ofLiteral("203.0.113.130");
    requireTheNetnsListenerAnswersDirectly(routed);
    long mark = Files.size(NETNS_LOG);

    OwnAddressLeg leg = launch(scratch, routed, NETNS_PORT);
    leg.print("203.0.113.130");

    assertThat(leg.curl())
        .containsExactly("FORWARD:204", "TUNNEL:200");
    assertThat(netnsLinesSince(mark))
        .hasSize(2)
        .allMatch(line -> line.startsWith("peer=203.0.113.1:") && line.contains(" local=203.0.113.130 "));
  }

  @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
  @CsvSource({
      "no-route-aaaa.example, 2001:db8:2::1, 203.0.113.130, route-enetunreach",
      "blackhole-aaaa.example, 2001:db8:3::1, 203.0.113.130, route-einval",
      "prohibit-aaaa.example, 2001:db8:4::1, 203.0.113.130, route-eacces",
      "blackhole-a.example, 203.0.113.33, 2001:db8:6::130, route-einval",
      "prohibit-a.example, 203.0.113.49, 2001:db8:6::130, route-eacces",
      "unreachable-aaaa.example, 2001:db8:7::1, 203.0.113.130, route-ehostunreach",
      "throw-aaaa.example, 2001:db8:8::1, 203.0.113.130, route-enetunreach",
      "unreachable-a.example, 203.0.113.65, 2001:db8:6::130, route-ehostunreach",
      "throw-a.example, 203.0.113.81, 2001:db8:6::130, route-enetunreach"
  })
  void connectsaDualStackNameThroughItsRoutedAddressAndDropsOneWithNoRouteOrUnderaRejectRoute(String name, String dropped,
      String routed, String reason, @TempDir Path scratch) throws IOException {
    InetAddress reachable = InetAddress.ofLiteral(routed);
    requireTheNetnsListenerAnswersDirectly(reachable);
    final long mark = Files.size(NETNS_LOG);
    InetAddress unreachable = InetAddress.ofLiteral(dropped);
    InJvmResolverProvider.answer(name, List.of(unreachable, reachable));
    OwnAddressLeg leg;
    try {
      leg = launch(scratch, name, NETNS_PORT);
    } finally {
      InJvmResolverProvider.forget(name);
    }
    leg.print(name + " " + dropped + " " + routed);

    assertThat(leg.curl())
        .containsExactly("FORWARD:204", "TUNNEL:200");
    assertThat(leg.lines())
        .filteredOn(line -> line.startsWith("resolved "))
        .isNotEmpty()
        .containsOnly("resolved " + name + " dropped " + unreachable.getHostAddress() + " " + reason);
    assertThat(netnsLinesSince(mark))
        .hasSize(2)
        .allMatch(line -> reachable.equals(localAddressOf(line)));
  }

  @Test
  void refusesaNat64FormWhoseEmbeddedIpv4TheKernelDeliversLocally(@TempDir Path scratch) throws IOException {
    InetAddress embedding = InetAddress.ofLiteral("64:ff9b::c633:6407");
    requireTheNetnsListenerAnswersDirectly(embedding);
    long mark = Files.size(NETNS_LOG);

    OwnAddressLeg leg = launch(scratch, embedding, NETNS_PORT);
    leg.print("64:ff9b::198.51.100.7");

    assertRefused(leg, OwnAddressCheckRefusal.OWN_ADDRESS, embedding);
    assertThat(netnsLinesSince(mark))
        .isEmpty();
  }

  @Test
  void passesaTargetWhoseLocalRouteSitsInaTableNoRuleConsults(@TempDir Path scratch) throws IOException {
    assumeTrue(!tableHundredRuleIsPresent(), "the rule " + TABLE_100_RULE + " is in place, so this leg ran in the run before it");
    InetAddress target = InetAddress.ofLiteral("203.0.113.200");
    requireTheNetnsListenerAnswersDirectly(target);
    long mark = Files.size(NETNS_LOG);

    OwnAddressLeg leg = launch(scratch, target, NETNS_PORT);
    leg.print("203.0.113.200 without the rule");

    assertThat(leg.curl())
        .containsExactly("FORWARD:204", "TUNNEL:200");
    assertThat(netnsLinesSince(mark))
        .hasSize(2);
  }

  @Test
  void refusesaTargetaRuleSendsToaLocalRouteInAnotherTable(@TempDir Path scratch) throws IOException {
    assumeTrue(tableHundredRuleIsPresent(), "the rule " + TABLE_100_RULE + " is not in place, add it with"
        + " scripts/own-address-rule.sh for this leg");
    InetAddress target = InetAddress.ofLiteral("203.0.113.200");
    String direct = directOutcome(target, listener.getLocalPort());
    System.out.println("[own address 203.0.113.200 with the rule] the kernel's own connect there: " + direct);

    OwnAddressLeg leg = launch(scratch, target, listener.getLocalPort());
    leg.print("203.0.113.200 with the rule");

    assertRefused(leg, OwnAddressCheckRefusal.OWN_ADDRESS, target);
    assertThat(received)
        .isEmpty();
    assertThat(direct)
        .isEqualTo("java.net.SocketException: Network is unreachable");
  }

  private static String directOutcome(InetAddress address, int port) {
    try {
      return "answered " + askDirectly(address, port);
    } catch (IOException refused) {
      return refused.toString();
    }
  }

  private static void assertRefused(OwnAddressLeg leg, String reason, InetAddress address) {
    String refused = " refused=" + reason + " " + address.getHostAddress();
    assertThat(leg.curl())
        .containsExactly("FORWARD:502", "TUNNEL:502");
    assertThat(leg.lines())
        .filteredOn(line -> line.startsWith("HTTP GET ") || line.startsWith("CONNECT "))
        .hasSize(4)
        .satisfiesExactly(
            line -> assertThat(line)
                .startsWith("HTTP GET ")
                .endsWith("/forward decision=ALLOW"),
            line -> assertThat(line)
                .startsWith("HTTP GET ")
                .endsWith("/forward" + refused),
            line -> assertThat(line)
                .startsWith("CONNECT ")
                .endsWith(" decision=ALLOW"),
            line -> assertThat(line)
                .startsWith("CONNECT ")
                .endsWith(refused)
        );
  }

  private void requireTheHostListenerAnswersDirectly(InetAddress address) throws IOException {
    String answer = askDirectly(address, listener.getLocalPort());
    assertThat(received)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("GET /control HTTP/1.1 from /"));
    System.out.println("[own address " + address.getHostAddress() + "] direct control answered " + answer + ", listener got "
        + received);
    received.clear();
  }

  private static void requireTheNetnsListenerAnswersDirectly(InetAddress address) throws IOException {
    long mark = Files.size(NETNS_LOG);
    String answer = askDirectly(address, NETNS_PORT);
    List<String> logged = netnsLinesSince(mark);
    System.out.println("[own address " + address.getHostAddress() + "] direct control answered " + answer + ", netns listener got "
        + logged);
    assertThat(logged)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .endsWith(" line=GET /control HTTP/1.1"));
  }

  private static String askDirectly(InetAddress address, int port) throws IOException {
    try (Socket direct = new Socket()) {
      direct.connect(new InetSocketAddress(address, port), 5000);
      direct.setSoTimeout(5000);
      direct.getOutputStream()
          .write("GET /control HTTP/1.1\r\nHost: control\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
      String answer = new String(direct.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
      return answer.lines()
          .findFirst()
          .orElse("nothing");
    }
  }

  private static List<String> netnsLinesSince(long mark) throws IOException {
    sleepQuietly(Duration.ofMillis(300));
    byte[] all = Files.readAllBytes(NETNS_LOG);
    String added = new String(all, (int) mark, all.length - (int) mark, StandardCharsets.ISO_8859_1);
    return added.lines()
        .filter(line -> line.startsWith("peer="))
        .toList();
  }

  private static InetAddress localAddressOf(String line) {
    int from = line.indexOf(" local=") + " local=".length();
    return InetAddress.ofLiteral(line.substring(from, line.indexOf(' ', from)));
  }

  private static boolean tableHundredRuleIsPresent() throws IOException {
    return TestProcesses.run(List.of("ip", "rule", "list"))
        .output()
        .contains(TABLE_100_RULE);
  }

  private OwnAddressLeg launch(Path scratch, InetAddress target, int port) throws IOException {
    return launch(scratch, target instanceof Inet6Address ? "[" + target.getHostAddress() + "]" : target.getHostAddress(), port);
  }

  private OwnAddressLeg launch(Path scratch, String host, int port) throws IOException {
    Path root = scratch.toRealPath();
    Path workspace = Files.createDirectory(root.resolve("workspace"));
    Path log = root.resolve("launch.log");
    String url = "http://" + host + ":" + port;
    String script = "curl --noproxy '' -g -s -o /dev/null -m 10 -w 'FORWARD:%{http_code}\\n' '" + url + "/forward';"
        + " curl --noproxy '' -g -p -s -o /dev/null -m 10 -w 'TUNNEL:%{http_connect}\\n' '" + url + "/tunnel'";
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .networkRule(NetworkRule.allowHost("*", "every host"))
        .build();
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    BwrapSandboxedProcessLauncher launcher = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), diagnostics::add);
    try (SandboxedProcess process = launcher.launch(request)) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(log);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      List<String> curl = output.lines()
          .filter(line -> line.startsWith("FORWARD:") || line.startsWith("TUNNEL:"))
          .toList();
      return new OwnAddressLeg(curl, List.copyOf(diagnostics), List.copyOf(received));
    }
  }

  private void accept() {
    while (!listener.isClosed()) {
      try (Socket client = listener.accept()) {
        client.setSoTimeout(5000);
        received.add(requestLine(client.getInputStream()) + " from " + client.getRemoteSocketAddress() + " at "
            + client.getLocalAddress());
        OutputStream reply = client.getOutputStream();
        reply.write(NO_CONTENT.getBytes(StandardCharsets.ISO_8859_1));
        reply.flush();
      } catch (IOException closedOrSilent) {
        NoOp.ignore(closedOrSilent);
      }
    }
  }

  private static String requestLine(InputStream in) throws IOException {
    StringBuilder head = new StringBuilder();
    int read;
    while ((read = in.read()) >= 0) {
      head.append((char) read);
      if (head.indexOf("\r\n\r\n") >= 0) {
        break;
      }
    }
    int end = head.indexOf("\r\n");
    return end < 0 ? head.toString() : head.substring(0, end);
  }

  private static void sleepQuietly(Duration duration) {
    try {
      Thread.sleep(duration);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
