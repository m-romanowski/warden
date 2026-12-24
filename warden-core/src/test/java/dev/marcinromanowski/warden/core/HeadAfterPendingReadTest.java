package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.channels.ReadPendingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.HttpStream;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.internal.HttpConnection;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.Promise;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@Timeout(60)
class HeadAfterPendingReadTest {

  private static final long WAIT_SECONDS = 15;
  private static final long POLL_MILLIS = 10;
  private static final String TAIL = "xGET http://after.example/ HTTP/1.1\r\nHost: after.example\r\n\r\n";

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void neverHandlesTheHeadBufferedBehindAnUploadWhoseClosingAnswerStillHasItsOwnReadPending(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> looked = new CopyOnWriteArrayList<>();
    CompletableFuture<Promise<List<InetSocketAddress>>> lookup = new CompletableFuture<>();
    AtomicReference<Request> upload = new AtomicReference<>();
    AtomicReference<DelayedRead> read = new AtomicReference<>();
    CountDownLatch demandFailed = new CountDownLatch(1);
    CountDownLatch completed = new CountDownLatch(1);
    Server server = delayingServer(upload, read, demandFailed, completed);
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory,
            List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            (host, port, context, promise) -> {
              looked.add(host + ":" + port);
              if (!lookup.complete(promise)) {
                promise.failed(new UnknownHostException(host));
              }
            }, server);
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("POST http://upload.example/ HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 1\r\n\r\n");
      final Promise<List<InetSocketAddress>> resolving = lookup.get(WAIT_SECONDS, TimeUnit.SECONDS);
      DelayedRead delayed = read.get();
      assertThat(delayed.registered.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      conversation.send(TAIL);
      assertThat(delayed.buffered.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();

      upload.get()
          .fail(new IOException("the upload failed while its read callback waited"));
      assertThat(demandFailed.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      assertThat(delayed.delivered.get())
          .isTrue();
      assertThat(delayed.pending.get())
          .isNotNull();
      resolving.failed(new UnknownHostException("upload.example"));

      final String answer = conversation.readToEnd();
      assertThat(completed.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      HttpConnection connection = (HttpConnection) upload.get()
          .getConnectionMetaData()
          .getConnection();
      awaitThat(() -> connection.getParser()
          .isTerminated());
      assertThat(delayed.shutBeforeDraining.get())
          .isTrue();
      assertThat(answer)
          .startsWith("HTTP/1.1 502 ")
          .containsOnlyOnce("\r\nConnection: close\r\n");
      assertThat(answer.split("HTTP/1.1 ", -1))
          .hasSize(2);
      assertThat(looked)
          .containsExactly("upload.example:80");
      assertThat(diagnostics)
          .filteredOn(line -> !line.startsWith("proxy "))
          .hasSize(2)
          .contains("HTTP POST http://upload.example/ decision=ALLOW")
          .anyMatch(line -> line.startsWith("HTTP POST http://upload.example/ refused=502 "));

      delayed.release();
      conversation.close();
      ProxyConnections.millisUntilNoneOpen(server, TimeUnit.SECONDS.toMillis(WAIT_SECONDS));
      assertThat(ProxyConnections.open(server))
          .isZero();
    }
  }

  private static Server delayingServer(
      AtomicReference<Request> upload,
      AtomicReference<DelayedRead> read,
      CountDownLatch demandFailed,
      CountDownLatch completed
  ) {
    return new Server() {
      @Override
      protected void doStart() throws Exception {
        for (Connector listener : getConnectors()) {
          HttpConnectionFactory production = listener.getConnectionFactory(HttpConnectionFactory.class);
          production.getHttpConfiguration()
              .addCustomizer((request, headers) -> {
                if (upload.compareAndSet(null, request)) {
                  request.addHttpStreamWrapper(stream -> new HttpStream.Wrapper(stream) {
                    @Override
                    public void succeeded() {
                      super.succeeded();
                      completed.countDown();
                    }
                  });
                  read.get()
                      .armed.set(true);
                  request.demand(demandFailed::countDown);
                }
                return request;
              });
          AbstractConnector accepting = (AbstractConnector) listener;
          accepting.addConnectionFactory(new HttpConnectionFactory(production.getHttpConfiguration()) {
            @Override
            public Connection newConnection(Connector connector, EndPoint socket) {
              DelayedRead delayed = new DelayedRead(socket);
              read.set(delayed);
              return production.newConnection(connector, delayed.endPoint());
            }
          });
        }
        super.doStart();
      }
    };
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
    }
    assertThat(reached.getAsBoolean())
        .isTrue();
  }

  private static final class DelayedRead implements Callback {

    private final EndPoint socket;
    private final ByteBuffer tail = BufferUtil.allocate(TAIL.getBytes(StandardCharsets.US_ASCII).length);
    private final AtomicBoolean armed = new AtomicBoolean();
    private final AtomicBoolean delivered = new AtomicBoolean();
    private final AtomicBoolean shutBeforeDraining = new AtomicBoolean();
    private final AtomicReference<Callback> pending = new AtomicReference<>();
    private final CountDownLatch registered = new CountDownLatch(1);
    private final CountDownLatch buffered = new CountDownLatch(1);

    private DelayedRead(EndPoint socket) {
      this.socket = socket;
    }

    private EndPoint endPoint() {
      return (EndPoint) Proxy.newProxyInstance(
          EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
            String name = method.getName();
            if ("fill".equals(name) && buffered.getCount() == 0 && !delivered.get()) {
              int filled = BufferUtil.append((ByteBuffer) arguments[0], tail);
              delivered.set(!tail.hasRemaining());
              return filled;
            }
            if ("isFillInterested".equals(name)) {
              return pending.get() != null || socket.isFillInterested();
            }
            if ("shutdownOutput".equals(name) && pending.get() != null) {
              Utf8HostEndPoint raw = (Utf8HostEndPoint) socket.getConnection()
                  .getEndPoint();
              shutBeforeDraining.compareAndSet(false, raw.draining() == null);
            }
            if (armed.get() && ("tryFillInterested".equals(name) || "fillInterested".equals(name))) {
              boolean accepted = pending.compareAndSet(null, (Callback) arguments[0]);
              if (accepted) {
                socket.fillInterested(this);
                registered.countDown();
              }
              if ("tryFillInterested".equals(name)) {
                return accepted;
              }
              if (!accepted) {
                throw new ReadPendingException();
              }
              return null;
            }
            try {
              return method.invoke(socket, arguments);
            } catch (InvocationTargetException thrown) {
              throw thrown.getCause();
            }
          }
      );
    }

    @Override
    public void succeeded() {
      try {
        while (tail.remaining() < tail.capacity()) {
          int filled = socket.fill(tail);
          if (filled < 0) {
            failed(new IOException("the client ended before the tail"));
            return;
          }
          if (filled == 0) {
            socket.fillInterested(this);
            return;
          }
        }
        buffered.countDown();
      } catch (IOException failure) {
        failed(failure);
      }
    }

    @Override
    public void failed(Throwable failure) {
      Callback callback = pending.getAndSet(null);
      if (callback != null) {
        callback.failed(failure);
      }
    }

    private void release() {
      armed.set(false);
      Callback callback = pending.getAndSet(null);
      if (callback != null) {
        callback.succeeded();
      }
    }
  }
}
