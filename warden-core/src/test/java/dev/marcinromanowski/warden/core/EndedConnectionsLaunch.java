package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;

final class EndedConnectionsLaunch {

  private static final List<NetworkRule> DENY_ALL = List.of(NetworkRule.denyAll("nothing leaves"));
  private static final byte[] DENIED = "GET http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
      .getBytes(StandardCharsets.US_ASCII);
  private static final SocketAddressResolver NO_LOOKUP = (host, port, context, promise) ->
      promise.failed(new UnknownHostException("no lookup"));
  private static final int CONNECTIONS = 2_000;
  private static final int ENDED_FIN_CONNECTIONS = 1_500;
  private static final int SILENT_CLIENTS = 200;
  private static final int WORKERS = 8;
  private static final long CHURN_NANOS = TimeUnit.SECONDS.toNanos(5);

  private EndedConnectionsLaunch() {
  }

  public static void main(String[] arguments) throws Exception {
    ProxyConnector connector = ProxyConnector.valueOf(arguments[1]);
    Path directory = Files.createTempDirectory("ended");
    Server server = new Server();
    try (SandboxProxyServer proxy = connector.start(directory, DENY_ALL, Optional.empty(), EndedConnectionsLaunch::ignored, NO_LOOKUP,
        server)) {
      switch (arguments[0]) {
        case "ended" -> ended(connector, proxy, directory);
        case "churn" -> churn(connector, proxy, directory);
        default -> silent(connector, proxy, server, directory);
      }
    } finally {
      Files.deleteIfExists(directory.resolve(ProxyConnector.PROXY_SOCKET));
      Files.deleteIfExists(directory);
    }
    System.exit(0);
  }

  private static void ignored(String line) {
    assert line != null;
  }

  private static void ended(ProxyConnector connector, SandboxProxyServer proxy, Path directory) throws Exception {
    long before = settledHeap();
    for (int each = 0; each < ENDED_FIN_CONNECTIONS; each++) {
      try (ProxyConversation conversation = openedEndingWithaFin(connector, proxy, directory)) {
        conversation.send(DENIED);
        conversation.input()
            .readAllBytes();
      }
    }
    System.out.println("held " + (settledHeap() - before) / ENDED_FIN_CONNECTIONS + " ended " + ENDED_FIN_CONNECTIONS + " port "
        + (connector == ProxyConnector.TCP ? proxy.port() : 0));
  }

  private static void churn(ProxyConnector connector, SandboxProxyServer proxy, Path directory) throws Exception {
    AtomicReference<Throwable> failure = new AtomicReference<>();
    AtomicLong answered = new AtomicLong();
    AtomicBoolean stop = new AtomicBoolean();
    List<Thread> workers = new ArrayList<>();
    for (int each = 0; each < WORKERS; each++) {
      workers.add(Thread.ofPlatform()
          .daemon()
          .start(() -> {
            while (!stop.get()) {
              try (ProxyConversation conversation = opened(connector, proxy, directory)) {
                conversation.send(DENIED);
                String answer = new String(conversation.input()
                    .readAllBytes(), StandardCharsets.ISO_8859_1);
                if (!answer.startsWith("HTTP/1.1 403")) {
                  failure.compareAndSet(null, new IOException("answered with " + answer.length() + " bytes"));
                }
                answered.incrementAndGet();
              } catch (IOException | Error failed) {
                failure.compareAndSet(null, failed);
              }
            }
          }));
    }
    TimeUnit.NANOSECONDS.sleep(CHURN_NANOS);
    stop.set(true);
    for (Thread worker : workers) {
      worker.join(TimeUnit.SECONDS.toMillis(30));
    }
    System.out.println("answered " + answered.get() + " failure " + failure.get());
  }

  private static void silent(ProxyConnector connector, SandboxProxyServer proxy, Server server, Path directory) throws Exception {
    for (int each = 0; each < CONNECTIONS; each++) {
      try (ProxyConversation warming = opened(connector, proxy, directory)) {
        warming.send(DENIED);
        warming.input()
            .readAllBytes();
      }
    }
    long idleHeld = heldByIdleClients(connector, proxy, server, directory);
    long before = settledHeap();
    List<ProxyConversation> clients = new ArrayList<>();
    for (int each = 0; each < SILENT_CLIENTS; each++) {
      ProxyConversation client = opened(connector, proxy, directory);
      client.send(DENIED);
      client.input()
          .readAllBytes();
      clients.add(client);
    }
    long whileDraining = settledHeap() - before;
    TimeUnit.MILLISECONDS.sleep(InputDrain.DRAIN_MILLIS + 500);
    long afterTheBound = settledHeap() - before;
    System.out.println("silent " + whileDraining / SILENT_CLIENTS + " after " + afterTheBound / SILENT_CLIENTS
        + " idle " + idleHeld / SILENT_CLIENTS);
    for (ProxyConversation client : clients) {
      client.close();
    }
  }

  private static long heldByIdleClients(ProxyConnector connector, SandboxProxyServer proxy, Server server, Path directory)
      throws Exception {
    AcceptedConnections accepted = AcceptedConnections.countedOn(server);
    long before = settledHeap();
    List<ProxyConversation> idle = new ArrayList<>();
    for (int each = 0; each < SILENT_CLIENTS; each++) {
      idle.add(accepted.next(() -> connector.openResettingOnClose(proxy, directory)));
    }
    long held = settledHeap() - before;
    for (ProxyConversation client : idle) {
      client.close();
    }
    TimeUnit.MILLISECONDS.sleep(500);
    return held;
  }

  private static ProxyConversation opened(ProxyConnector connector, SandboxProxyServer proxy, Path directory) throws IOException {
    while (true) {
      try {
        return connector.openResettingOnClose(proxy, directory);
      } catch (ConnectException acceptQueueFull) {
        Thread.onSpinWait();
      }
    }
  }

  private static ProxyConversation openedEndingWithaFin(ProxyConnector connector, SandboxProxyServer proxy, Path directory)
      throws IOException {
    while (true) {
      try {
        return connector.open(proxy, directory);
      } catch (ConnectException acceptQueueFull) {
        Thread.onSpinWait();
      }
    }
  }

  private static long settledHeap() throws InterruptedException {
    Runtime runtime = Runtime.getRuntime();
    for (int each = 0; each < 3; each++) {
      System.gc();
      TimeUnit.MILLISECONDS.sleep(50);
    }
    return runtime.totalMemory() - runtime.freeMemory();
  }
}
