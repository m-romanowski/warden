package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assumptions.assumeThat;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ProxyPortHoldTest {

  private static final long IDLE_TIMEOUT_MILLIS = 1234L;
  private static final int CONNECT_MILLIS = 500;
  private static final InetAddress NOT_ON_THIS_MACHINE = InetAddress.ofLiteral("192.0.2.1");
  private static final long LAUNCH_SECONDS = 20;
  private static final int PORT_CANDIDATES = 50;
  private static final String IPV6_REFUSAL = "Cannot hold the proxy's port on ::1, because this JVM cannot open an IPv6 socket there, "
      + "as when it was started with java.net.preferIPv4Stack=true";
  private static final String NATIVE_ACCESS_REFUSAL = "warden holds the proxy's port on macOS's wildcard addresses through the "
      + "foreign function API, because the JDK cannot set IPV6_V6ONLY, and needs native access, which this JVM does not grant it."
      + " Start the JVM with --enable-native-access=ALL-UNNAMED.";

  @Test
  void givesEveryConnectorItOpensTheIdleTimeoutItIsGiven() {
    try (
        ProxyPortHold held = ProxyPortHold.open(
            new Server(), InetAddress.getLoopbackAddress(), SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS
        )
    ) {
      assertThat(held.listening())
          .isNotEmpty()
          .allSatisfy(connector -> assertThat(connector.getIdleTimeout())
              .isEqualTo(IDLE_TIMEOUT_MILLIS));
      held.listening()
          .forEach(ServerConnector::close);
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void holdsEveryOtherLoopbackAddressBoundWithoutListeningAndWithoutReuse() throws IOException {
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<InetAddress> held = new ArrayList<>();
    List<String> reusable = new ArrayList<>();
    List<String> boundAgain = new ArrayList<>();
    List<String> connected = new ArrayList<>();
    try (
        ProxyPortHold hold = ProxyPortHold.open(
            SandboxProxyServer.newServer(), primary, SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS
        )
    ) {
      for (SocketChannel channel : hold.heldChannels()) {
        InetSocketAddress local = (InetSocketAddress) channel.getLocalAddress();
        held.add(local.getAddress());
        if (channel.getOption(StandardSocketOptions.SO_REUSEADDR) || channel.getOption(StandardSocketOptions.SO_REUSEPORT)) {
          reusable.add(local.toString());
        }
        if (bindsReusing(local)) {
          boundAgain.add(local.toString());
        }
        if (connects(local.getAddress(), local.getPort())) {
          connected.add(local.toString());
        }
      }
      hold.listening()
          .forEach(ServerConnector::close);
    }

    assertThat(held)
        .containsAll(ProxyPortHold.otherLoopbackAddresses(primary));
    assertThat(reusable)
        .isEmpty();
    assertThat(boundAgain)
        .isEmpty();
    assertThat(connected)
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void adoptedHoldsKeepEveryOtherLoopbackAddressBoundWithoutListeningAndWithoutReuse(@TempDir Path sessions) throws IOException {
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<InetAddress> held = new ArrayList<>();
    List<String> reusable = new ArrayList<>();
    List<String> boundAgain = new ArrayList<>();
    List<String> connected = new ArrayList<>();
    try (
        ProxyPortHold hold = ProxyPortHold.open(
            SandboxProxyServer.newServer(), primary, SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS
        )
    ) {
      int port = hold.listening()
          .getFirst()
          .getLocalPort();
      SessionHolds holds = hold.adopt();
      try {
        for (HoldSnapshot address : addressesOf(holds)) {
          InetSocketAddress local = new InetSocketAddress(address.address()
              .orElseThrow(), port);
          held.add(local.getAddress());
          if (address.options()
              .get(HoldSocketOption.SO_REUSEADDR) || address.options()
              .get(HoldSocketOption.SO_REUSEPORT)) {
            reusable.add(local.toString());
          }
          if (bindsReusing(local)) {
            boundAgain.add(local.toString());
          }
          if (connects(local.getAddress(), port)) {
            connected.add(local.toString());
          }
        }
      } finally {
        hold.listening()
            .forEach(ServerConnector::close);
        TestEndProofs.closeHolds(sessions, holds);
      }
    }

    assertThat(held)
        .containsAll(ProxyPortHold.otherLoopbackAddresses(primary));
    assertThat(reusable)
        .isEmpty();
    assertThat(boundAgain)
        .isEmpty();
    assertThat(connected)
        .isEmpty();
  }

  private static List<HoldSnapshot> addressesOf(SessionHolds holds) {
    return holds.snapshot()
        .stream()
        .filter(snapshot -> snapshot.kind() == HoldKind.ADDRESS)
        .toList();
  }

  @Test
  void triesAnotherPortWhenTheFirstIsTakenOnAnAddressOffLoopback() throws IOException {
    List<InetAddress> offLoopback = ProxyPortHold.addresses(false);
    assumeThat(offLoopback)
        .isNotEmpty();
    InetAddress elsewhere = offLoopback.getFirst();
    try (SocketChannel taken = takenOnlyOffLoopback(elsewhere, List.of())) {
      InetSocketAddress takenAddress = (InetSocketAddress) taken.getLocalAddress();
      int takenPort = takenAddress.getPort();
      try (
          ProxyPortHold held = ProxyPortHold.open(
              new Server(), InetAddress.getLoopbackAddress(), List.of(), List.of(elsewhere), SandboxProxyServer.connectionFactory(),
              IDLE_TIMEOUT_MILLIS, attempt -> attempt == 0 ? takenPort : 0
          )
      ) {
        int port = held.listening()
            .getFirst()
            .getLocalPort();
        held.listening()
            .forEach(ServerConnector::close);

        assertThat(port)
            .isNotEqualTo(takenPort)
            .isPositive();
      }
    }
  }

  @Test
  void triesTwentyPortsAndNamesTheAddressLastTakenWhenNoneIsFreeEverywhere() throws IOException {
    long before = openDescriptors();

    assertThatThrownBy(() -> ProxyPortHold.open(
        new Server(), InetAddress.getLoopbackAddress(), List.of(NOT_ON_THIS_MACHINE), List.of(), SandboxProxyServer.connectionFactory(),
        IDLE_TIMEOUT_MILLIS, attempt -> 0
    ))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Found no port free on every local address in 20 attempts, the last one taken on 192.0.2.1");
    assertThat(openDescriptors())
        .isLessThanOrEqualTo(before);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void bindsThePortWithoutListeningOnEveryAddressOffLoopbackAndReleasesEachAtClose() throws IOException {
    List<InetAddress> offLoopback = ProxyPortHold.addresses(false);
    assumeThat(offLoopback)
        .isNotEmpty();
    List<String> boundByAnother = new ArrayList<>();
    List<String> reached = new ArrayList<>();
    List<String> stillHeld = new ArrayList<>();
    int port;
    try (
        ProxyPortHold held = ProxyPortHold.open(
            new Server(), InetAddress.getLoopbackAddress(), SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS
        )
    ) {
      port = held.listening()
          .getFirst()
          .getLocalPort();
      for (InetAddress address : offLoopback) {
        if (binds(address, port, false) || binds(address, port, true)) {
          boundByAnother.add(address.getHostAddress());
        }
        if (connects(address, port)) {
          reached.add(address.getHostAddress());
        }
      }
      held.listening()
          .forEach(ServerConnector::close);
    }
    for (InetAddress address : offLoopback) {
      if (!binds(address, port, false) && ProxyPortHold.addresses(false)
          .contains(address)) {
        stillHeld.add(address.getHostAddress());
      }
    }

    assertThat(boundByAnother)
        .isEmpty();
    assertThat(reached)
        .isEmpty();
    assertThat(stillHeld)
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void keepsTheListenersPortAfterJettyClosesItUntilTheHoldCloses(@TempDir Path sessions) {
    InetAddress primary = InetAddress.ofLiteral("127.0.0.1");
    boolean takenWhileHeld;
    int port;
    try (ProxyPortHold held = ProxyPortHold.open(new Server(), primary, SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS)) {
      port = held.listening()
          .getFirst()
          .getLocalPort();
      held.listening()
          .forEach(ServerConnector::close);
      SessionHolds holds = held.adopt();

      assertThat(holds.snapshot())
          .filteredOn(snapshot -> snapshot.kind() == HoldKind.LISTENER_COPY)
          .hasSize(1);
      takenWhileHeld = !binds(primary, port, true);
      TestEndProofs.closeHolds(sessions, holds);
    }

    assertThat(takenWhileHeld)
        .isTrue();
    assertThat(binds(primary, port, true))
        .isTrue();
  }

  @Test
  void releasesEveryBindingOfEveryAttemptWhenTheLastAddressOffLoopbackIsTakenOnEach() throws IOException {
    List<InetAddress> offLoopback = ProxyPortHold.addresses(false);
    assumeThat(offLoopback)
        .hasSizeGreaterThan(1);
    InetAddress last = offLoopback.getLast();
    List<SocketChannel> taken = new ArrayList<>();
    long before = openDescriptors();
    try {
      assertThatThrownBy(() -> ProxyPortHold.open(
          new Server(), InetAddress.getLoopbackAddress(), ProxyPortHold.otherLoopbackAddresses(InetAddress.getLoopbackAddress()),
          offLoopback, SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, attempt -> portTakenOnlyOffLoopback(last, taken)
      ))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessage("Found no port free on every local address in 20 attempts, the last one taken on " + last.getHostAddress());

      assertThat(openDescriptors())
          .isLessThanOrEqualTo(before + taken.size());
    } finally {
      for (SocketChannel channel : taken) {
        channel.close();
      }
    }
  }

  @Test
  void neverHandsOutaPortBusyOnLoopbackAsOneTakenOnlyOffIt() throws IOException {
    List<InetAddress> offLoopback = ProxyPortHold.addresses(false);
    assumeThat(offLoopback)
        .isNotEmpty();
    try (SocketChannel busy = boundWithoutReuse(InetAddress.getLoopbackAddress(), 0)) {
      int busyPort = portOf(busy);

      try (SocketChannel taken = takenOnlyOffLoopback(offLoopback.getLast(), List.of(busyPort))) {
        assertThat(portOf(taken))
            .isNotEqualTo(busyPort);
      }
    }
  }

  @Test
  void skipsAnAddressOffLoopbackThatNoSocketCanBindAtAll() {
    try (
        ProxyPortHold held = ProxyPortHold.open(
            new Server(), InetAddress.getLoopbackAddress(), List.of(), List.of(NOT_ON_THIS_MACHINE), SandboxProxyServer.connectionFactory(),
            IDLE_TIMEOUT_MILLIS, attempt -> 0
        )
    ) {
      assertThat(held.listening())
          .singleElement()
          .satisfies(connector -> assertThat(connector.getLocalPort())
              .isPositive());
      held.listening()
          .forEach(ServerConnector::close);
    }
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a JVM started on the IPv4 stack | -Djava.net.preferIPv4Stack=true | | refused",
      "a JVM started on the IPv4 stack in upper case | -Djava.net.preferIPv4Stack=TRUE | | refused",
      "a JVM started on the IPv4 stack whose property is set false | -Djava.net.preferIPv4Stack=true | false | refused",
      "a JVM started on the IPv4 stack whose property is cleared | -Djava.net.preferIPv4Stack=true | clear | refused",
      "a JVM started on both stacks | -Dport.hold=plain | | held",
      "a JVM started on both stacks whose property is set true | -Dport.hold=plain | true | held"
  })
  @EnabledOnOs(OS.MAC)
  void refusesaLaunchWhoseJvmCannotOpenIpv6AtLoopbackAndHoldsIpv6LoopbackOtherwise(
      String name,
      String started,
      String changedLater,
      String expected
  ) throws Exception {
    List<String> command = new ArrayList<>(List.of(
        ProcessHandle.current()
            .info()
            .command()
            .orElseThrow(), started, "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        PortHoldLaunch.class.getName()
    ));
    if (changedLater != null) {
      command.add(changedLater);
    }
    Process launch = TestProcesses.start(command);
    String outcome = "nothing";
    try (BufferedReader output = new BufferedReader(new InputStreamReader(launch.getInputStream(), StandardCharsets.UTF_8))) {
      outcome = output.lines()
          .filter(line -> line.startsWith("held ") || line.startsWith("refused "))
          .findFirst()
          .orElse(outcome);
      if (outcome.startsWith("held ")) {
        outcome = "held " + listensAtIpv6Loopback(Integer.parseInt(outcome.substring("held ".length())));
        launch.getOutputStream()
            .write('\n');
        launch.getOutputStream()
            .flush();
      }
    } finally {
      if (!launch.waitFor(LAUNCH_SECONDS, TimeUnit.SECONDS)) {
        launch.destroyForcibly();
      }
    }

    assertThat(outcome)
        .isEqualTo(expected.equals("held") ? "held [::1]" : "refused " + IPV6_REFUSAL);
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a JVM given no native access | -Dport.hold=plain | refused",
      "a JVM that allows illegal native access | --illegal-native-access=allow | refused",
      "a JVM that grants native access to every unnamed module | --enable-native-access=ALL-UNNAMED | held"
  })
  @EnabledOnOs(OS.MAC)
  void refusesToHoldTheWildcardsInaJvmThatGivesWardenNoNativeAccessBeforeAnythingIsLinked(String name, String started,
      String expected) throws Exception {
    Process launch = TestProcesses.start(List.of(ProcessHandle.current()
        .info()
        .command()
        .orElseThrow(), started, "-cp", System.getProperty("java.class.path"), PortHoldLaunch.class.getName()));
    List<String> lines = new ArrayList<>();
    try (BufferedReader output = new BufferedReader(new InputStreamReader(launch.getInputStream(), StandardCharsets.UTF_8))) {
      String line;
      while ((line = output.readLine()) != null) {
        lines.add(line);
        if (line.startsWith("held ")) {
          launch.getOutputStream()
              .write('\n');
          launch.getOutputStream()
              .flush();
        }
      }
    } finally {
      if (!launch.waitFor(LAUNCH_SECONDS, TimeUnit.SECONDS)) {
        launch.destroyForcibly();
      }
    }
    System.out.println("NATIVE-ACCESS " + name + " " + lines);

    assertThat(lines)
        .noneMatch(line -> line.contains("restricted method"));
    assertThat(lines)
        .filteredOn(line -> line.startsWith("held ") || line.startsWith("refused "))
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith(expected.equals("held") ? "held " : "refused " + NATIVE_ACCESS_REFUSAL));
  }

  private static String listensAtIpv6Loopback(int port) {
    try (ServerSocket listener = new ServerSocket()) {
      listener.bind(new InetSocketAddress(InetAddress.ofLiteral("::1"), port), 1);
      return "and a listener binds [::1]";
    } catch (IOException held) {
      return "[::1]";
    }
  }

  private static boolean bindsReusing(InetSocketAddress local) throws IOException {
    try (SocketChannel another = SocketChannel.open(local.getAddress() instanceof Inet6Address ? StandardProtocolFamily.INET6
        : StandardProtocolFamily.INET)) {
      another.setOption(StandardSocketOptions.SO_REUSEADDR, true);
      another.setOption(StandardSocketOptions.SO_REUSEPORT, true);
      another.bind(local);
      return true;
    } catch (IOException taken) {
      return false;
    }
  }

  private static int portTakenOnlyOffLoopback(InetAddress address, List<SocketChannel> taken) {
    try {
      SocketChannel channel = takenOnlyOffLoopback(address, List.of());
      taken.add(channel);
      return portOf(channel);
    } catch (IOException untaken) {
      throw new UncheckedIOException(untaken);
    }
  }

  private static SocketChannel takenOnlyOffLoopback(InetAddress address, List<Integer> offeredFirst) throws IOException {
    for (int tried = 0; tried < PORT_CANDIDATES; tried++) {
      int port = tried < offeredFirst.size() ? offeredFirst.get(tried) : freeOnLoopback();
      if (!binds(InetAddress.getLoopbackAddress(), port, false)) {
        continue;
      }
      Optional<SocketChannel> taken = boundIfFree(address, port);
      if (taken.isPresent()) {
        return taken.get();
      }
    }
    throw new IOException("Found no port free on loopback and on " + address.getHostAddress() + " in " + PORT_CANDIDATES + " candidates");
  }

  private static int freeOnLoopback() throws IOException {
    try (SocketChannel probe = boundWithoutReuse(InetAddress.getLoopbackAddress(), 0)) {
      return portOf(probe);
    }
  }

  private static int portOf(SocketChannel channel) throws IOException {
    InetSocketAddress bound = (InetSocketAddress) channel.getLocalAddress();
    return bound.getPort();
  }

  private static Optional<SocketChannel> boundIfFree(InetAddress address, int port) throws IOException {
    SocketChannel channel = SocketChannel.open(family(address));
    try {
      channel.setOption(StandardSocketOptions.SO_REUSEADDR, false);
      channel.bind(new InetSocketAddress(address, port));
      return Optional.of(channel);
    } catch (IOException taken) {
      channel.close();
      return Optional.empty();
    }
  }

  private static SocketChannel boundWithoutReuse(InetAddress address, int port) throws IOException {
    SocketChannel channel = SocketChannel.open(family(address));
    channel.setOption(StandardSocketOptions.SO_REUSEADDR, false);
    channel.bind(new InetSocketAddress(address, port));
    return channel;
  }

  private static boolean binds(InetAddress address, int port, boolean reuseAddress) {
    try (SocketChannel channel = SocketChannel.open(family(address))) {
      channel.setOption(StandardSocketOptions.SO_REUSEADDR, reuseAddress);
      channel.bind(new InetSocketAddress(address, port));
      return true;
    } catch (IOException taken) {
      return false;
    }
  }

  private static boolean connects(InetAddress address, int port) throws SocketException {
    NetworkInterface link = NetworkInterface.getByInetAddress(address);
    if (link != null && link.isPointToPoint()) {
      return false;
    }
    try (Socket socket = new Socket()) {
      socket.connect(new InetSocketAddress(address, port), CONNECT_MILLIS);
      return true;
    } catch (IOException refused) {
      return false;
    }
  }

  private static StandardProtocolFamily family(InetAddress address) {
    return address instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
  }

  private static long openDescriptors() throws IOException {
    try (Stream<Path> descriptors = Files.list(Path.of("/dev/fd"))) {
      return descriptors.count();
    }
  }
}
