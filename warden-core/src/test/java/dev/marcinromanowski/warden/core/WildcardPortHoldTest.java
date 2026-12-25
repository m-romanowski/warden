package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.IntUnaryOperator;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class WildcardPortHoldTest {

  private static final long IDLE_TIMEOUT_MILLIS = 30_000L;
  private static final InetAddress IPV6_LOOPBACK = InetAddress.ofLiteral("::1");
  private static final String UNBINDABLE_ANYWHERE = "refused 49";
  private static final String IN_USE = "refused 48";
  private static final int LANDED_SECONDS = 3;
  private static final long STEPPING_BOUND_MILLIS = 60_000L;

  @ParameterizedTest
  @ValueSource(strings = {"127.0.0.1", "::1"})
  void holdsBothWildcardsBoundWithoutListeningBesideItsListenerItsCopyAndEveryOtherHold(String primary, @TempDir Path sessions)
      throws IOException {
    List<String> sockets;
    List<String> options = new ArrayList<>();
    int held;
    int copies;
    try (ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.ofLiteral(primary),
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS)) {
      int port = hold.listening()
          .getFirst()
          .getLocalPort();
      sockets = OwnTcpSockets.at(port);
      held = hold.held();
      SessionHolds holds = hold.adopt();
      List<HoldSnapshot> snapshot = holds.snapshot();
      for (HoldSnapshot wildcard : snapshot) {
        if (wildcard.kind() == HoldKind.WILDCARD) {
          options.add(wildcard.address()
              .orElseThrow()
              .getHostAddress() + " " + optionsOf(wildcard));
        }
      }
      copies = (int) snapshot.stream()
          .filter(each -> each.kind() == HoldKind.LISTENER_COPY)
          .count();
      hold.listening()
          .forEach(ServerConnector::close);
      TestEndProofs.closeHolds(sessions, holds);
    }
    System.out.println("WILDCARD-HOLD primary=" + primary + " held=" + held + " sockets=" + sockets + " options=" + options);

    assertThat(copies)
        .isEqualTo(1);
    assertThat(sockets)
        .filteredOn(socket -> socket.endsWith(" LISTEN"))
        .hasSize(2)
        .containsOnly(sockets.stream()
            .filter(socket -> socket.endsWith(" LISTEN"))
            .findFirst()
            .orElseThrow());
    assertThat(sockets)
        .filteredOn(socket -> socket.endsWith(" CLOSED"))
        .hasSize(held - copies);
    assertThat(sockets)
        .filteredOn(socket -> socket.contains(" *:"))
        .containsExactlyInAnyOrder("IPv6 *:" + portOf(sockets) + " CLOSED", "IPv4 *:" + portOf(sockets) + " CLOSED");
    assertThat(options)
        .containsExactly("0:0:0:0:0:0:0:0 IPV6_V6ONLY=on SO_REUSEADDR=on SO_REUSEPORT=off",
            "0.0.0.0 SO_REUSEADDR=on SO_REUSEPORT=off");
  }

  @ParameterizedTest
  @ValueSource(strings = {"127.0.0.1", "::1"})
  void refusesEveryForeignBindOnaWildcardAtItsPortWhileItHoldsIt(String primary, @TempDir Path directory) throws IOException {
    List<ForeignBind> binds = ForeignSockets.wildcards();
    Map<ForeignBind, String> whileHeld;
    int port;
    try (ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.ofLiteral(primary),
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS)) {
      port = hold.listening()
          .getFirst()
          .getLocalPort();
      whileHeld = ForeignSockets.bindEach(directory, port, binds);
      hold.listening()
          .forEach(ServerConnector::close);
    }
    Map<ForeignBind, String> afterTheHold = ForeignSockets.bindEach(directory, port, binds);
    whileHeld.forEach((bind, outcome) -> System.out.println("WILDCARD-BIND primary=" + primary + " " + bind + " held " + outcome
        + " after " + afterTheHold.get(bind)));

    assertThat(whileHeld)
        .hasSize(20)
        .allSatisfy((bind, outcome) -> assertThat(outcome)
            .isEqualTo(unbindableAnywhere(bind) ? UNBINDABLE_ANYWHERE : IN_USE));
    assertThat(afterTheHold)
        .hasSize(20)
        .allSatisfy((bind, outcome) -> assertThat(outcome)
            .isEqualTo(unbindableAnywhere(bind) ? UNBINDABLE_ANYWHERE : ForeignSockets.BOUND));
    assertThat(binds)
        .filteredOn(bind -> !unbindableAnywhere(bind))
        .hasSize(16);
  }

  private static boolean unbindableAnywhere(ForeignBind bind) {
    return bind.mapped() && bind.v6only() == 1;
  }

  @ParameterizedTest
  @CsvSource({"true, false", "false, true", "true, true"})
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void neverHandsItsPortToaSocketThatConnectsWithoutBinding(boolean reuseAddress, boolean reusePort, @TempDir Path directory)
      throws Exception {
    String control;
    String controlPending;
    long controlMillis;
    try (SocketChannel specificOnly = SocketChannel.open(StandardProtocolFamily.INET6);
        SocketChannel pending = SocketChannel.open(StandardProtocolFamily.INET6)) {
      specificOnly.bind(new InetSocketAddress(IPV6_LOOPBACK, 0));
      InetSocketAddress heldPortLocal = (InetSocketAddress) specificOnly.getLocalAddress();
      int heldPort = heldPortLocal.getPort();
      int pendingPort = pendingAt(pending, heldPort);
      long started = System.nanoTime();
      control = ForeignSockets.stepWithoutBinding(directory, heldPort, "::1", pendingPort, reuseAddress, reusePort, LANDED_SECONDS);
      controlMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
      controlPending = SimultaneousOpens.finished(pending);
    }
    String stepped;
    String productPending;
    long steppedMillis;
    try (ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.ofLiteral("127.0.0.1"),
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS);
        SocketChannel pending = SocketChannel.open(StandardProtocolFamily.INET6)) {
      int port = hold.listening()
          .getFirst()
          .getLocalPort();
      int pendingPort = pendingAt(pending, port);
      long started = System.nanoTime();
      stepped = ForeignSockets.stepWithoutBinding(directory, port, "::1", pendingPort, reuseAddress, reusePort, LANDED_SECONDS);
      steppedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
      productPending = SimultaneousOpens.finished(pending);
      hold.listening()
          .forEach(ServerConnector::close);
    }
    System.out.println("NO-BIND SO_REUSEADDR=" + reuseAddress + " SO_REUSEPORT=" + reusePort + " randomize_ports="
        + ForeignSockets.randomizedPorts() + " control " + control + " in " + controlMillis + " ms, pending " + controlPending
        + ", at the proxy's hold " + stepped + " in " + steppedMillis + " ms, pending " + productPending);

    assertThat(control)
        .startsWith("STEP landed ")
        .endsWith(" connected");
    assertThat(controlPending)
        .isEqualTo("connected");
    assertThat(stepped)
        .startsWith("STEP passed ");
    assertThat(productPending)
        .isEqualTo("pending");
    assertThat(steppedMillis)
        .isLessThan(STEPPING_BOUND_MILLIS);
  }

  @ParameterizedTest
  @ValueSource(strings = {"127.0.0.1", "::1"})
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void takesAnotherPortWhenaForeignSocketSitsOnaWildcardAtItFirst(String primary, @TempDir Path directory) throws Exception {
    InetAddress given = InetAddress.ofLiteral(primary);
    List<String> squats = new ArrayList<>();
    List<String> moved = new ArrayList<>();
    List<String> controls = new ArrayList<>();
    for (ForeignBind bind : ForeignSockets.wildcards()) {
      if (bind.mapped() && bind.v6only() == 1) {
        continue;
      }
      for (boolean listening : new boolean[] {false, true}) {
        String variant = bind + (listening ? " listening" : " bound");
        int port = ForeignSockets.freePort();
        try (Squatter squatter = ForeignSockets.squat(directory, port, bind, listening)) {
          squats.add(variant + " " + squatter.outcome());
          moved.add(variant + " " + portTaken(given, port, attempt -> attempt == 0 ? port : 0));
        }
        controls.add(variant + " " + portTaken(given, port, attempt -> port));
      }
    }
    squats.forEach(line -> System.out.println("WILDCARD-SQUAT primary=" + primary + " " + line));
    moved.forEach(line -> System.out.println("WILDCARD-SQUAT primary=" + primary + " " + line));

    assertThat(squats)
        .hasSize(32)
        .allMatch(line -> line.endsWith(" SQUAT bound"));
    assertThat(moved)
        .allMatch(line -> line.endsWith(" another port"));
    assertThat(controls)
        .allMatch(line -> line.endsWith(" the same port"));
  }

  private static String portTaken(InetAddress primary, int port, IntUnaryOperator portForAttempt) {
    PortHoldTargets targets = new PortHoldTargets(ProxyPortHold.otherLoopbackAddresses(primary), List.of(),
        WildcardHolds.forThisPlatform());
    try (ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), primary, targets,
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, portForAttempt)) {
      int taken = hold.listening()
          .getFirst()
          .getLocalPort();
      hold.listening()
          .forEach(ServerConnector::close);
      return taken == port ? "the same port" : taken > 0 ? "another port" : "no port " + taken;
    } catch (SandboxEstablishmentException refused) {
      return "refused " + refused.getMessage();
    }
  }

  private static int pendingAt(SocketChannel pending, int port) throws IOException {
    pending.bind(new InetSocketAddress(IPV6_LOOPBACK, 0));
    InetSocketAddress pendingPortLocal = (InetSocketAddress) pending.getLocalAddress();
    int pendingPort = pendingPortLocal.getPort();
    pending.configureBlocking(false);
    pending.connect(new InetSocketAddress(IPV6_LOOPBACK, port));
    return pendingPort;
  }

  private static String optionsOf(HoldSnapshot wildcard) {
    StringBuilder options = new StringBuilder();
    for (var option : wildcard.options()
        .entrySet()) {
      options.append(options.isEmpty() ? "" : " ")
          .append(option.getKey())
          .append(option.getValue() ? "=on" : "=off");
    }
    return options.toString();
  }

  private static String portOf(List<String> sockets) {
    String listening = sockets.stream()
        .filter(socket -> socket.endsWith(" LISTEN"))
        .findFirst()
        .orElseThrow();
    String name = listening.split(" ")[1];
    return name.substring(name.lastIndexOf(':') + 1);
  }
}
