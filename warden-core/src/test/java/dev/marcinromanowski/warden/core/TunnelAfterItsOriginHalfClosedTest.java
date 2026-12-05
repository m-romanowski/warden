package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class TunnelAfterItsOriginHalfClosedTest {

  private static final String FROM_THE_ORIGIN = "hello";
  private static final String FROM_THE_CLIENT = "after";
  private static final int ORIGIN_READ_MILLIS = 5_000;

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void carriesWhatTheClientSendsAfterItsOriginHalfClosedTheTunnel(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String fromTheOrigin;
    String atTheOrigin;
    try (ServerSocket origin = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
      CompletableFuture<String> received = CompletableFuture.supplyAsync(() -> halfCloseThenRead(origin));
      try (
          SandboxProxyServer proxy = connector.start(socketDirectory, List.of(NetworkRule.allowHost("*", "every host")),
              Optional.empty(), NoOp::ignore, (host, port, context, promise) -> promise.succeeded(
                  List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort()))));
          ProxyConversation client = connector.open(proxy, socketDirectory)
      ) {
        client.send("CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n");
        client.readHead();
        fromTheOrigin = client.readToEnd();
        client.send(FROM_THE_CLIENT);
        atTheOrigin = received.get(ORIGIN_READ_MILLIS * 2L, TimeUnit.MILLISECONDS);
      }
    }

    assertThat(fromTheOrigin)
        .isEqualTo(FROM_THE_ORIGIN);
    assertThat(atTheOrigin)
        .isEqualTo(FROM_THE_CLIENT);
  }

  private static String halfCloseThenRead(ServerSocket origin) {
    try (Socket accepted = origin.accept()) {
      accepted.setSoTimeout(ORIGIN_READ_MILLIS);
      accepted.getOutputStream()
          .write(FROM_THE_ORIGIN.getBytes(StandardCharsets.US_ASCII));
      accepted.shutdownOutput();
      InputStream in = accepted.getInputStream();
      return new String(in.readNBytes(FROM_THE_CLIENT.length()), StandardCharsets.US_ASCII);
    } catch (IOException failed) {
      return failed.toString();
    }
  }
}
