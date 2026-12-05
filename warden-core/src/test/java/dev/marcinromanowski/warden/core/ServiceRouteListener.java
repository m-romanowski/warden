package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.function.Predicate;

final class ServiceRouteListener implements AutoCloseable {

  static final Duration LATE_ARRIVAL = Duration.ofSeconds(4);
  static final Duration COLD_APP_WINDOW = Duration.ofSeconds(20);

  static final int CONNECTION_LIMIT = 8 * 1024 * 1024;
  private static final int REPLIES_HELD = 256;
  private static final Duration EVIDENCE_WAIT = Duration.ofSeconds(15);

  private final ServerSocket socket;
  private final List<Socket> connections = new ArrayList<>();
  private final List<ConnectionRecord> received = Collections.synchronizedList(new ArrayList<>());
  private final List<Thread> evidence = Collections.synchronizedList(new ArrayList<>());
  private boolean closed;
  private final List<String> senders = Collections.synchronizedList(new ArrayList<>());

  private ServiceRouteListener(ServerSocket socket) {
    this.socket = socket;
    Thread accepting = new Thread(this::accept, "service-route-listener");
    accepting.setDaemon(true);
    accepting.start();
  }

  static ServiceRouteListener open() throws IOException {
    ServerSocket socket = new ServerSocket();
    socket.bind(new InetSocketAddress(ServiceRoutes.guestAddress(), 0), 50);
    return new ServiceRouteListener(socket);
  }

  String host() {
    return socket.getInetAddress()
        .getHostAddress();
  }

  int port() {
    return socket.getLocalPort();
  }

  String url(String path) {
    return "http://" + host() + ":" + port() + "/" + path;
  }

  boolean receivesWithin(Predicate<String> request, Duration limit) {
    Instant deadline = Instant.now()
        .plus(limit);
    while (!holdsReceived(request) && Instant.now()
        .isBefore(deadline)) {
      ServiceRoutes.sleep(Duration.ofMillis(100));
    }
    return holdsReceived(request);
  }

  private boolean holdsReceived(Predicate<String> request) {
    return receivedSoFar()
        .stream()
        .anyMatch(request);
  }

  private List<String> receivedSoFar() {
    synchronized (received) {
      assertThat(received.stream()
          .filter(ConnectionRecord::passedTheLimit)
          .map(ConnectionRecord::size)
          .toList())
          .isEmpty();
      return received.stream()
          .map(ConnectionRecord::text)
          .toList();
    }
  }

  List<String> receivedAfterLateArrivals() {
    return receivedAfter(LATE_ARRIVAL);
  }

  List<String> receivedAfter(Duration window) {
    ServiceRoutes.sleep(window);
    return receivedSoFar();
  }

  List<String> sendersAfterLateArrivals() {
    ServiceRoutes.sleep(LATE_ARRIVAL);
    synchronized (senders) {
      return List.copyOf(senders);
    }
  }

  private void accept() {
    while (!socket.isClosed()) {
      try {
        Socket accepted = socket.accept();
        ConnectionRecord arrival = new ConnectionRecord(CONNECTION_LIMIT);
        synchronized (connections) {
          if (closed) {
            accepted.close();
            return;
          }
          connections.add(accepted);
          received.add(arrival);
          evidence.add(Thread.ofPlatform()
              .daemon()
              .start(() -> senders.add(senderEvidence(accepted))));
        }
        Thread.ofPlatform()
            .daemon()
            .start(() -> serve(accepted, arrival));
      } catch (IOException _) {
        if (socket.isClosed()) {
          return;
        }
      }
    }
  }

  private static void serve(Socket accepted, ConnectionRecord arrival) {
    BlockingQueue<byte[]> replies = new LinkedBlockingQueue<>(REPLIES_HELD);
    Thread answering = Thread.ofPlatform()
        .daemon()
        .start(() -> answer(accepted, replies));
    try (accepted) {
      InputStream in = accepted.getInputStream();
      ServiceRouteExchange exchange = new ServiceRouteExchange(replies::offer);
      byte[] buffer = new byte[8192];
      int read;
      while ((read = in.read(buffer)) > 0 && arrival.append(buffer, read)) {
        exchange.received(buffer, read);
      }
    } catch (IOException _) {
      return;
    } finally {
      answering.interrupt();
    }
  }

  private static void answer(Socket accepted, BlockingQueue<byte[]> replies) {
    try {
      OutputStream out = accepted.getOutputStream();
      while (true) {
        out.write(replies.take());
        out.flush();
      }
    } catch (IOException | InterruptedException _) {
      return;
    }
  }

  private String senderEvidence(Socket accepted) {
    try {
      SandboxExecResult lsof = TestProcesses.run(List.of("/usr/sbin/lsof", "-nP", "-iTCP@" + host() + ":" + port()));
      String listed = lsof.output()
          .replace('\n', ' ')
          .trim();
      return "peer=" + accepted.getRemoteSocketAddress() + " lsof=" + listed;
    } catch (IOException failure) {
      return "peer=" + accepted.getRemoteSocketAddress() + " lsof-error=" + failure;
    }
  }

  @Override
  public void close() throws IOException {
    synchronized (connections) {
      closed = true;
    }
    socket.close();
    synchronized (connections) {
      for (Socket connection : connections) {
        connection.close();
      }
    }
    Instant deadline = Instant.now()
        .plus(EVIDENCE_WAIT);
    for (Thread sender : List.copyOf(evidence)) {
      try {
        sender.join(Duration.ofMillis(Math.max(1, Duration.between(Instant.now(), deadline)
            .toMillis())));
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
        return;
      }
    }
  }
}
