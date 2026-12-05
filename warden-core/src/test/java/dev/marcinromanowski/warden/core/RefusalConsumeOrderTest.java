package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class RefusalConsumeOrderTest {

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("refusalsWithTheirBodies")
  void readsTheRequestToWhereJettyCanBeforeTheRefusalsHeadIsWritten(
      ProxyConnector connector,
      RefusalHead refusal,
      String name,
      String framedBody,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<ConsumeOrderStream> streams = new CopyOnWriteArrayList<>();
    Server server = new Server();
    String answer;
    int reached;
    try (
        ServerSocket origin = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                new NetworkRule(InetAddress.getLoopbackAddress()
                    .getHostAddress(), Optional.empty(), Decision.DENY, "the denied address"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), line -> {
            }, (host, port, context, promise) -> promise.succeeded(
                List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort()))
            ), server
        )
    ) {
      origin.setSoTimeout(1);
      Stream.of(server.getConnectors())
          .map(RefusalConsumeOrderTest::configuration)
          .distinct()
          .forEach(configuration -> configuration.addCustomizer((request, responseHeaders) -> {
            request.addHttpStreamWrapper(stream -> {
              ConsumeOrderStream recording = new ConsumeOrderStream(stream);
              streams.add(recording);
              return recording;
            });
            return request;
          }));
      answer = exchange(connector, proxy, socketDirectory, refusal.head(connector, proxy) + framedBody);
      reached = accepted(origin);
    }

    assertThat(reached)
        .isZero();
    assertThat(answer)
        .startsWith("HTTP/1.1 403 ");
    assertThat(streams)
        .singleElement()
        .satisfies(stream -> assertThat(stream.events()
            .subList(0, stream.events()
                .indexOf(ConsumeOrderStream.HEAD)))
            .first()
            .isEqualTo(ConsumeOrderStream.CONSUMED_BEFORE_THE_HEAD));
  }

  static Stream<Arguments> refusalsWithTheirBodies() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(RefusalHead.values())
            .flatMap(refusal -> Stream.of(
                Arguments.of(connector, refusal, "a counted body", "Content-Length: 5\r\n\r\nabcde"),
                Arguments.of(connector, refusal, "chunk lines ending in a bare line feed",
                    "Transfer-Encoding: chunked\r\n\r\n5\nabcde\n0\n\n"
                )
            )));
  }

  private static HttpConfiguration configuration(Connector connector) {
    AbstractConnector accepting = (AbstractConnector) connector;
    HttpConnectionFactory factory = accepting.getConnectionFactory(HttpConnectionFactory.class);
    return factory.getHttpConfiguration();
  }

  private static int accepted(ServerSocket origin) throws IOException {
    try (Socket reaching = origin.accept()) {
      return 1;
    } catch (SocketTimeoutException none) {
      return 0;
    }
  }

  private static String exchange(ProxyConnector connector, SandboxProxyServer proxy, Path socketDirectory, String request)
      throws IOException {
    try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
      conversation.send(request);
      return conversation.readHead();
    }
  }
}
