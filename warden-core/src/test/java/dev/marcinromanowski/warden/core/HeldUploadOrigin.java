package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;

final class HeldUploadOrigin implements AutoCloseable {

  private static final long GATE_SECONDS = 5;
  private static final long READ_POLL_MILLIS = 5;

  private final ServerSocket listener;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();
  private final CountDownLatch held = new CountDownLatch(1);
  private final CountDownLatch resetting = new CountDownLatch(1);
  private final CountDownLatch reset = new CountDownLatch(1);
  private final CountDownLatch released = new CountDownLatch(1);
  private final AtomicBoolean reportedSent = new AtomicBoolean();

  private HeldUploadOrigin(ServerSocket listener) {
    this.listener = listener;
  }

  static HeldUploadOrigin start() throws IOException {
    HeldUploadOrigin origin = new HeldUploadOrigin(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()));
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  void holdsTheUploadsOf(Server proxyServer) {
    proxyServer.getContainedBeans(HttpClient.class)
        .forEach(client -> {
          client.getRequestListeners()
              .addHeadersListener(request -> holdTheUpload());
          client.getRequestListeners()
              .addSuccessListener(request -> reportedSent.set(true));
        });
  }

  SocketAddressResolver resolver() {
    int port = listener.getLocalPort();
    return (host, requested, context, promise) -> promise.succeeded(
        List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))
    );
  }

  boolean awaitTheUploadHeld() throws InterruptedException {
    return held.await(GATE_SECONDS, TimeUnit.SECONDS);
  }

  static boolean awaitTheWholeRequestRead(Server proxyServer, long requestBytes) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(GATE_SECONDS);
    while (bytesRead(proxyServer) < requestBytes) {
      if (System.nanoTime() >= deadline) {
        return false;
      }
      TimeUnit.MILLISECONDS.sleep(READ_POLL_MILLIS);
    }
    return true;
  }

  boolean resetTheUpstream() throws InterruptedException {
    resetting.countDown();
    return reset.await(GATE_SECONDS, TimeUnit.SECONDS);
  }

  void releaseTheUpload() {
    released.countDown();
  }

  boolean uploadReportedSent() {
    return reportedSent.get();
  }

  private static long bytesRead(Server proxyServer) {
    return Stream.of(proxyServer.getConnectors())
        .flatMap(connector -> connector.getConnectedEndPoints()
            .stream())
        .mapToLong(endPoint -> endPoint.getConnection() == null ? 0 : endPoint.getConnection()
            .getBytesIn())
        .sum();
  }

  private void holdTheUpload() {
    held.countDown();
    try {
      released.await(GATE_SECONDS, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private void serve() {
    while (!listener.isClosed()) {
      try {
        Socket socket = listener.accept();
        accepted.add(socket);
        Thread.ofPlatform()
            .daemon()
            .start(() -> resetOnceAsked(socket));
      } catch (IOException closed) {
        return;
      }
    }
  }

  private void resetOnceAsked(Socket socket) {
    try (socket) {
      resetting.await(GATE_SECONDS, TimeUnit.SECONDS);
      socket.setSoLinger(true, 0);
    } catch (IOException | InterruptedException ended) {
      Thread.onSpinWait();
    } finally {
      reset.countDown();
    }
  }

  @Override
  public void close() throws IOException {
    released.countDown();
    resetting.countDown();
    listener.close();
    for (Socket socket : accepted) {
      socket.close();
    }
  }
}
