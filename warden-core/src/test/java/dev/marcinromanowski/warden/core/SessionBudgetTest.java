package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class SessionBudgetTest {

  private static final long HELD_MILLIS = 500;
  private static final int READ_MILLIS = 5_000;
  private static final long POLL_MILLIS = 10;
  private static final String HEAD = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

  @Test
  @Timeout(value = 30, unit = TimeUnit.SECONDS)
  void checksAndInsertsUnderOneLockAcrossAcceptors() throws Exception {
    CountDownLatch bothHeld = new CountDownLatch(2);
    SessionBudget budget = new SessionBudget(1, () -> awaitQuietly(bothHeld));
    List<SocketChannel> channels = List.of(SocketChannel.open(), SocketChannel.open());
    try {
      Thread first = Thread.ofPlatform()
          .start(() -> budget.onAccepting(channels.getFirst()));
      Thread second = Thread.ofPlatform()
          .start(() -> budget.onAccepting(channels.getLast()));
      first.join();
      second.join();

      assertThat(budget.servedCount())
          .isEqualTo(1);
      assertThat(budget.refusingCount())
          .isEqualTo(1);
    } finally {
      for (SocketChannel channel : channels) {
        channel.close();
      }
    }
  }

  @Test
  @Timeout(value = 30, unit = TimeUnit.SECONDS)
  void freesTheSlotOfaConnectionWhoseSetUpFailed() throws Exception {
    AtomicBoolean failed = new AtomicBoolean();
    SessionBudget budget = new SessionBudget(2);
    Utf8HostConnectionFactory factory = new Utf8HostConnectionFactory(new HttpConfiguration(), read -> {
      if (failed.compareAndSet(false, true)) {
        throw new IllegalStateException("the first connection cannot be set up");
      }
      return new Utf8HostRequestStream(read.getRequestHeaderSize(), read.getHttpCompliance());
    }, budget);
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server, factory);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    connector.addBean(budget);
    server.addConnector(connector);
    server.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) {
        response.setStatus(200);
        callback.succeeded();
        return true;
      }
    });
    server.start();
    List<Socket> clients = new ArrayList<>();
    try {
      try (Socket unset = connect(connector)) {
        assertThat(statusOf(unset))
            .isEmpty();
      }
      awaitNoneServed(budget);
      for (int each = 0; each < 3; each++) {
        clients.add(connect(connector));
      }

      assertThat(statusOf(clients.get(0)))
          .isEqualTo("HTTP/1.1 200 OK");
      assertThat(statusOf(clients.get(1)))
          .isEqualTo("HTTP/1.1 200 OK");
      assertThat(statusOf(clients.get(2)))
          .isEqualTo("HTTP/1.1 503 Service Unavailable");
    } finally {
      for (Socket client : clients) {
        client.close();
      }
      server.stop();
    }
  }

  private static Socket connect(ServerConnector connector) throws IOException {
    Socket socket = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort());
    socket.setSoTimeout(READ_MILLIS);
    return socket;
  }

  private static String statusOf(Socket client) {
    StringBuilder line = new StringBuilder();
    try {
      client.getOutputStream()
          .write(HEAD.getBytes(StandardCharsets.US_ASCII));
      InputStream input = client.getInputStream();
      int next;
      while ((next = input.read()) >= 0 && next != '\r') {
        line.append((char) next);
      }
    } catch (IOException ended) {
      return line.toString();
    }
    return line.toString();
  }

  private static void awaitNoneServed(SessionBudget budget) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READ_MILLIS);
    while (budget.servedCount() > 0 && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    latch.countDown();
    try {
      latch.await(HELD_MILLIS, TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
