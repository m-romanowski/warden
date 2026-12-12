package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.ServerSocketChannel;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.MAC)
class FfmHoldSocketBindingTest {

  private static final FfmHoldSocketBinding BINDING = FfmHoldSocketBinding.link();
  private static final int ADDRESS_IN_USE = -48;
  private static final int NOT_OPEN = 1 << 20;

  @ParameterizedTest
  @CsvSource({"true, IPV6_V6ONLY, 1", "true, SO_REUSEADDR, 4", "true, SO_REUSEPORT, 512", "false, SO_REUSEADDR, 4",
      "false, SO_REUSEPORT, 512"})
  void readsBackEachOptionOffOnaNewSocketThenAsItWasSet(boolean ipv6, HoldSocketOption option, int on) {
    int descriptor = BINDING.open(ipv6);
    int fresh;
    int setOn;
    int readOn;
    int setOff;
    int readOff;
    try {
      fresh = BINDING.read(descriptor, option);
      setOn = BINDING.set(descriptor, option, true);
      readOn = BINDING.read(descriptor, option);
      setOff = BINDING.set(descriptor, option, false);
      readOff = BINDING.read(descriptor, option);
    } finally {
      BINDING.close(descriptor);
    }
    System.out.println("HOLD-OPTION " + (ipv6 ? "inet6" : "inet") + " " + option + " fresh=" + fresh + " on=" + readOn + " off="
        + readOff);

    assertThat(descriptor)
        .isPositive();
    assertThat(List.of(fresh, setOn, readOn, setOff, readOff))
        .containsExactly(0, 0, on, 0, 0);
  }

  @ParameterizedTest
  @CsvSource({"true, ::", "false, 0.0.0.0"})
  void closesItsSocketSoTheWildcardItHeldBindsAgain(boolean ipv6, String wildcard) throws IOException {
    int port = ForeignSockets.freePort();
    int descriptor = BINDING.open(ipv6);
    int bound = BINDING.bindWildcard(descriptor, ipv6, port);
    List<String> whileOpen = OwnTcpSockets.at(port);
    String bindWhileOpen = bindsWithoutReuse(ipv6, wildcard, port);
    int closed = BINDING.close(descriptor);
    List<String> afterClose = OwnTcpSockets.at(port);
    String bindAfterClose = bindsWithoutReuse(ipv6, wildcard, port);
    System.out.println("HOLD-CLOSE " + wildcard + " port=" + port + " bound=" + bound + " open " + whileOpen + " " + bindWhileOpen
        + " closed=" + closed + " after " + afterClose + " " + bindAfterClose);

    assertThat(bound)
        .isZero();
    assertThat(whileOpen)
        .containsExactly((ipv6 ? "IPv6" : "IPv4") + " *:" + port + " CLOSED");
    assertThat(bindWhileOpen)
        .isEqualTo("refused");
    assertThat(closed)
        .isZero();
    assertThat(afterClose)
        .isEmpty();
    assertThat(bindAfterClose)
        .isEqualTo("bound");
  }

  @Test
  void bindsNoWildcardAtaPortaListenerAlreadyHoldsThere() throws IOException {
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.INET6)) {
      listener.bind(new InetSocketAddress(InetAddress.ofLiteral("::"), 0));
      InetSocketAddress portLocal = (InetSocketAddress) listener.getLocalAddress();
      int port = portLocal.getPort();
      int descriptor = BINDING.open(true);
      int bound;
      try {
        BINDING.set(descriptor, HoldSocketOption.SO_REUSEADDR, true);
        bound = BINDING.bindWildcard(descriptor, true, port);
      } finally {
        BINDING.close(descriptor);
      }

      assertThat(bound)
          .isEqualTo(ADDRESS_IN_USE);
    }
  }

  @Test
  void opensEverySocketCloseOnExec() {
    int descriptor = BINDING.open(false);
    try {
      assertThat(descriptor)
          .isNotNegative();
      assertThat(BINDING.closeOnExec(descriptor))
          .isTrue();
    } finally {
      BINDING.close(descriptor);
    }
  }

  @Test
  void bindsaSpecificAddressSoaListenerCannotTakeItsPort() throws IOException {
    InetAddress loopback = InetAddress.ofLiteral("127.0.0.1");
    int descriptor = BINDING.open(false);
    try {
      int bound = BINDING.bindAddress(descriptor, loopback, 0);

      assertThat(bound)
          .isZero();
    } finally {
      BINDING.close(descriptor);
    }
  }

  @Test
  void copiesThisJvmsOwnListenerAsaSocketNamingTheSameKernelSocket() throws IOException {
    InetAddress loopback = InetAddress.ofLiteral("127.0.0.1");
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.INET)) {
      listener.bind(new InetSocketAddress(loopback, 0));
      InetSocketAddress bound = (InetSocketAddress) listener.getLocalAddress();
      int port = bound.getPort();

      try (HeldDescriptor copy = ListenerDiscovery.copyOf(BINDING, ProcessHandle.current()
          .pid(), loopback, port)) {
        assertThat(BINDING.fileType(copy.descriptor()))
            .isEqualTo(ListenerDiscovery.SOCKET_FILE);
        assertThat(BINDING.closeOnExec(copy.descriptor()))
            .isTrue();
      }
    }
  }

  @Test
  void namesTheErrnoOfaDescriptorThisJvmDoesNotHold() {
    SocketAnswer answer = BINDING.socketOf(ProcessHandle.current()
        .pid(), NOT_OPEN);

    assertThat(answer.errno())
        .isEqualTo(ListenerDiscovery.EBADF);
  }

  @Test
  void readsTheLocalPortAndListeningStateOfThisJvmsListener() throws IOException {
    InetAddress loopback = InetAddress.ofLiteral("127.0.0.1");
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.INET)) {
      listener.bind(new InetSocketAddress(loopback, 0));
      InetSocketAddress bound = (InetSocketAddress) listener.getLocalAddress();
      int port = bound.getPort();
      long pid = ProcessHandle.current()
          .pid();
      List<String> listening = BINDING.listDescriptors(pid, 4096)
          .descriptors()
          .stream()
          .filter(listed -> listed.type() == ListenerDiscovery.SOCKET_DESCRIPTOR)
          .map(listed -> BINDING.socketOf(pid, listed.descriptor()))
          .flatMap(answer -> answer.facts()
              .stream())
          .filter(facts -> facts.listensAt(loopback, port))
          .map(facts -> facts.localPort() + " " + facts.kind())
          .toList();

      assertThat(listening)
          .containsExactly(port + " " + ListenerDiscovery.TCP_KIND);
    }
  }

  private static String bindsWithoutReuse(boolean ipv6, String wildcard, int port) {
    try (ServerSocketChannel probe = ServerSocketChannel.open(ipv6 ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET)) {
      probe.setOption(StandardSocketOptions.SO_REUSEADDR, false);
      probe.bind(new InetSocketAddress(InetAddress.ofLiteral(wildcard), port));
      return "bound";
    } catch (IOException taken) {
      return "refused";
    }
  }
}
