package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

class BwrapNetworkBridgeHalfCloseTest {

  private static final long ANSWER_AFTER_MILLIS = 1500;
  private static final long LISTEN_MILLIS = 300;
  private static final int READ_MILLIS = 10_000;
  private static final byte[] ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);

  @Test
  @Timeout(60)
  void passesaClientsHalfCloseOnAndKeepsItsAnswerComingAfterwards(@TempDir Path tempDirParameter) throws Exception {
    Optional<Path> socat = socat();
    assumeTrue(socat.isPresent());
    Path proxySocket = tempDirParameter.resolve("proxy.sock");
    int port;
    try (ServerSocket free = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      port = free.getLocalPort();
    }
    try (ServerSocketChannel proxy = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
      proxy.bind(UnixDomainSocketAddress.of(proxySocket));
      Thread.ofPlatform()
          .daemon()
          .start(() -> answerLateAfterTheClientsEnd(proxy));
      Process bridge = TestProcesses.start(
          BwrapNetworkBridgeScript.egressBridge(socat.get()
              .toString(), port, proxySocket.toString())
      );
      try {
        Thread.sleep(LISTEN_MILLIS);
        String got;
        try (Socket client = new Socket(InetAddress.getLoopbackAddress(), port)) {
          client.setSoTimeout(READ_MILLIS);
          client.getOutputStream()
              .write("GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
          client.shutdownOutput();
          got = new String(client.getInputStream()
              .readAllBytes(), StandardCharsets.US_ASCII);
        }

        assertThat(got)
            .isEqualTo(new String(ANSWER, StandardCharsets.US_ASCII));
      } finally {
        bridge.destroy();
      }
    }
  }

  private static void answerLateAfterTheClientsEnd(ServerSocketChannel proxy) {
    try (SocketChannel accepted = proxy.accept()) {
      ByteBuffer read = ByteBuffer.allocate(4096);
      while (accepted.read(read) >= 0) {
        read.clear();
      }
      Thread.sleep(ANSWER_AFTER_MILLIS);
      accepted.write(ByteBuffer.wrap(ANSWER));
    } catch (IOException | InterruptedException ended) {
      return;
    }
  }

  private static Optional<Path> socat() {
    String path = System.getenv("PATH");
    return path == null ? Optional.empty() : List.of(path.split(":"))
        .stream()
        .map(entry -> Path.of(entry, "socat"))
        .filter(Files::isExecutable)
        .findFirst();
  }
}
