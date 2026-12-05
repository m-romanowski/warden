package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class OwnAddressProxyRefusalTest {

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("ownAndOnLinkTargets")
  void refusesTheTargetEvenWhenaRuleNamesIt(ProxyConnector connector, String request, String target, String refused,
      @TempDir Path socketDirectory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    OwnAddressSources sources = NoOwnAddresses.listing(List.of(
        new OwnInterfaceAddress("lo", InetAddress.ofLiteral("192.0.2.10"), 32),
        new OwnInterfaceAddress("wveth0", InetAddress.ofLiteral("203.0.113.1"), 30)
    ));
    String head;
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, List.of(NetworkRule.allowHost(target, "the rule naming it")),
            Optional.empty(), lines::add, new SandboxSocketAddressResolver(InetAddress::getAllByName, sources));
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(request);
      head = conversation.readHead();
    }

    assertThat(head)
        .startsWith("HTTP/1.1 502 ");
    assertThat(lines)
        .contains(refused);
  }

  static Stream<Arguments> ownAndOnLinkTargets() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, "CONNECT 192.0.2.10:443 HTTP/1.1\r\nHost: 192.0.2.10:443\r\n\r\n", "192.0.2.10",
                "CONNECT 192.0.2.10:443 refused=own-address 192.0.2.10"),
            Arguments.of(connector, "GET http://192.0.2.10/ HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n", "192.0.2.10",
                "HTTP GET http://192.0.2.10/ refused=own-address 192.0.2.10"),
            Arguments.of(connector, "CONNECT 203.0.113.2:443 HTTP/1.1\r\nHost: 203.0.113.2:443\r\n\r\n", "203.0.113.2",
                "CONNECT 203.0.113.2:443 refused=on-link-address 203.0.113.2"),
            Arguments.of(connector, "GET http://203.0.113.2/ HTTP/1.1\r\nHost: 203.0.113.2\r\n\r\n", "203.0.113.2",
                "HTTP GET http://203.0.113.2/ refused=on-link-address 203.0.113.2")
        ));
  }
}
