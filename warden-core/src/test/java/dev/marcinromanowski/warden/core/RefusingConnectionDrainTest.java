package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class RefusingConnectionDrainTest {

  private static final int READ_MILLIS = 5_000;
  private static final long POLL_MILLIS = 10;

  @Test
  @Timeout(value = 30, unit = TimeUnit.SECONDS)
  void writesTheWholeRefusalBeforeItsDrainEvenWhenTheWriteCompletesLater() throws Exception {
    SessionBudget budget = new SessionBudget(1);
    Server server = new Server();
    ServerConnector connector = new DeferredWriteConnector(server, budget);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    connector.addBean(budget);
    server.addConnector(connector);
    server.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) {
        callback.succeeded();
        return true;
      }
    });
    server.start();
    List<Socket> clients = new ArrayList<>();
    try {
      clients.add(connect(connector));
      awaitServed(budget);
      Socket past = connect(connector);
      clients.add(past);

      assertThat(statusLine(past.getInputStream()))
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

  private static void awaitServed(SessionBudget budget) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READ_MILLIS);
    while (budget.servedCount() < 1 && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }

  private static String statusLine(InputStream input) {
    StringBuilder line = new StringBuilder();
    try {
      int next;
      while ((next = input.read()) >= 0 && next != '\r') {
        line.append((char) next);
      }
    } catch (IOException ended) {
      return line + " " + ended.getClass()
          .getSimpleName();
    }
    return line.isEmpty() ? "no answer" : line.toString();
  }
}
