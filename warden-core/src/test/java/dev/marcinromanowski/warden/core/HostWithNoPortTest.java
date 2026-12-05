package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpTester;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class HostWithNoPortTest {

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("headsWhoseHostIsAnAddress")
  void decidesaHostFieldThatIsAnAddressWithNoPortWhateverItsLastGroupSpells(
      ProxyConnector connector,
      String request,
      String decidedLine,
      int port,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> lookups = new CopyOnWriteArrayList<>();
    List<String> lines = new CopyOnWriteArrayList<>();
    String answer;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), lines::add,
            (host, lookedPort, context, promise) -> {
              lookups.add(String.valueOf(lookedPort));
              promise.failed(new UnknownHostException("no lookup"));
            }
        )
    ) {
      answer = connector.exchange(proxy, socketDirectory, request.getBytes(StandardCharsets.UTF_8));
    }

    assertThat(HttpTester.parseResponse(answer)
        .getStatus())
        .isEqualTo(502);
    assertThat(lookups)
        .containsExactly(String.valueOf(port));
    assertThat(lines)
        .contains(decidedLine);
  }

  static Stream<Arguments> headsWhoseHostIsAnAddress() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of("2001:db8::ab", "2001:db8::0", "2001:db8::8:0", "2001:db8::8", "::ffff:1.2.3.4")
            .flatMap(host -> Stream.of(
                Arguments.of(
                    connector, "GET /x HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n",
                    "HTTP GET http://[" + host + "]/x decision=ALLOW", 80
                ),
                Arguments.of(
                    connector, "GET http://[" + host + "]/x HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n",
                    "HTTP GET http://[" + host + "]/x decision=ALLOW", 80
                ),
                Arguments.of(
                    connector, "CONNECT [" + host + "]:81 HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
                    "CONNECT [" + host + "]:81 decision=ALLOW", 81
                )
            )));
  }
}
