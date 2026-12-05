package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpTester;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

class OriginEndsAfterItsHeadTest {

  private static final String REQUEST = "GET http://origin.example/x HTTP/1.1\r\nHost: origin.example\r\nConnection: close\r\n\r\n";

  @ParameterizedTest(name = "{0} {1} reset {2}")
  @MethodSource("headsAnOriginEndsAfter")
  void answersTheStatusItsLineNamesAndNothingOfTheOriginsHead(
      ProxyConnector connector,
      String originHead,
      boolean reset,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    String answer;
    try (
        ServerSocket origin = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), lines::add,
            (host, port, context, promise) -> promise.succeeded(
                List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort()))
            )
        )
    ) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> writeHeadAndEnd(origin, originHead, reset));
      answer = connector.exchange(proxy, socketDirectory, REQUEST);
    }

    HttpTester.Response response = HttpTester.parseResponse(answer);
    assertThat(response.getStatus())
        .isEqualTo(502);
    assertThat(response.getContent())
        .isEqualTo("502 Bad Gateway\n");
    assertThat(response.get(HttpHeader.SET_COOKIE))
        .isNull();
    assertThat(lines)
        .filteredOn(line -> line.contains("refused="))
        .singleElement()
        .asString()
        .startsWith("HTTP GET http://origin.example/x refused=502 ");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void countsTheOneOhOneItsClientReadAsItsAnswerRatherThanSayingNoAnswer(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    String answer;
    try (
        ServerSocket origin = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), lines::add,
            (host, port, context, promise) -> promise.succeeded(
                List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort()))
            )
        )
    ) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> writeHeadAndEnd(origin, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n", false));
      answer = connector.exchange(proxy, socketDirectory, REQUEST);
    }

    assertThat(answer)
        .startsWith("HTTP/1.1 101 ");
    assertThat(lines)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly("HTTP GET http://origin.example/x decision=ALLOW");
  }

  static Stream<Arguments> headsAnOriginEndsAfter() {
    List<String> heads = List.of(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=b\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=b\r\n\r\n"
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> heads.stream()
            .flatMap(head -> Stream.of(true, false)
                .map(reset -> Arguments.of(connector, head, reset))));
  }

  private static void writeHeadAndEnd(ServerSocket origin, String head, boolean reset) {
    try (Socket accepted = origin.accept()) {
      byte[] seen = new byte[REQUEST.length()];
      assertThat(accepted.getInputStream()
          .read(seen))
          .isPositive();
      accepted.getOutputStream()
          .write(head.getBytes(StandardCharsets.US_ASCII));
      if (reset) {
        accepted.setSoLinger(true, 0);
      }
    } catch (IOException ended) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
