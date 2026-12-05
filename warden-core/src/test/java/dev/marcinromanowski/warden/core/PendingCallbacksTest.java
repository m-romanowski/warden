package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.channels.SelectableChannel;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.io.EofException;
import org.eclipse.jetty.io.SelectorManager;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class PendingCallbacksTest {

  private static final int READ_MILLIS = 5_000;
  private static final long POLL_MILLIS = 10;
  private static final int REQUESTS = 20;
  private static final String REQUEST = "GET /next HTTP/1.1\r\nHost: origin.example\r\n\r\n";

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void forgetsEveryCompletedCallbackOfaKeepAliveConnection() throws Exception {
    Server server = new Server();
    PendingCallbacks pending = new PendingCallbacks(server.getThreadPool());
    ServerConnector connector = listening(server, pending);
    server.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) {
        response.getHeaders()
            .put(HttpHeader.CONTENT_LENGTH, 2);
        Content.Sink.write(response, true, "ok", pending.track(request, callback));
        return true;
      }
    });
    server.start();
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort())) {
      client.setSoTimeout(READ_MILLIS);
      for (int each = 0; each < REQUESTS; each++) {
        client.getOutputStream()
            .write(REQUEST.getBytes(StandardCharsets.US_ASCII));
        assertThat(answer(client.getInputStream()))
            .isEqualTo("HTTP/1.1 200 OK");
      }
      awaitThat(() -> pending.trackedCount() == 0);

      assertThat(pending.trackedCount())
          .isZero();
    } finally {
      server.stop();
    }
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void failsaCallbackTrackedAfterItsConnectionClosed() throws Exception {
    Server server = new Server();
    PendingCallbacks pending = new PendingCallbacks(server.getThreadPool());
    ServerConnector connector = listening(server, pending);
    List<SelectableChannel> closed = new CopyOnWriteArrayList<>();
    connector.addBean(new SelectorManager.AcceptListener() {
      @Override
      public void onClosed(SelectableChannel channel) {
        closed.add(channel);
      }
    });
    List<Throwable> failed = new CopyOnWriteArrayList<>();
    List<Boolean> closedBeforeTracking = new CopyOnWriteArrayList<>();
    server.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) throws Exception {
        EndPoint endPoint = request.getConnectionMetaData()
            .getConnection()
            .getEndPoint();
        endPoint.close();
        SelectableChannel channel = (SelectableChannel) endPoint.getTransport();
        awaitThat(() -> closed.contains(channel));
        closedBeforeTracking.add(closed.contains(channel));
        pending.track(request, Callback.from(callback, failure -> {
          failed.add(failure);
          callback.failed(failure);
        }));
        return true;
      }
    });
    server.start();
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort())) {
      client.setSoTimeout(READ_MILLIS);
      client.getOutputStream()
          .write(REQUEST.getBytes(StandardCharsets.US_ASCII));
      awaitThat(() -> !failed.isEmpty());

      assertThat(closedBeforeTracking)
          .containsExactly(true);
      assertThat(failed)
          .singleElement()
          .isInstanceOf(EofException.class);
      assertThat(pending.trackedCount())
          .isZero();
    } finally {
      server.stop();
    }
  }

  private static ServerConnector listening(Server server, PendingCallbacks pending) {
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    connector.addBean(pending);
    server.addConnector(connector);
    return connector;
  }

  private static String answer(InputStream input) throws IOException {
    StringBuilder head = new StringBuilder();
    while (!head.toString()
        .endsWith("\r\n\r\n")) {
      int next = input.read();
      if (next < 0) {
        break;
      }
      head.append((char) next);
    }
    input.readNBytes(2);
    return head.toString()
        .lines()
        .findFirst()
        .orElse("");
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READ_MILLIS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }
}
