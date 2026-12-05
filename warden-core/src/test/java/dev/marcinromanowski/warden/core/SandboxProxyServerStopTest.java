package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.unixdomain.server.UnixDomainServerConnector;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.Timeout.ThreadMode;
import org.junit.jupiter.api.io.TempDir;

class SandboxProxyServerStopTest {

  private final CountDownLatch never = new CountDownLatch(1);
  @TempDir
  Path scratch;

  @AfterEach
  void releaseTheStopThatNeverReturns() {
    never.countDown();
  }

  @Test
  void slowStopRunsOnItsOwnNamedDaemonThreadThatHasEndedWhenTheStopReturns() throws Exception {
    AtomicReference<Thread> stoppedOn = new AtomicReference<>();
    Server server = new Server() {
      @Override
      protected void doStop() throws Exception {
        stoppedOn.set(Thread.currentThread());
        Thread.sleep(200);
        super.doStop();
      }
    };
    server.start();

    SandboxProxyServer.stopServer(server);

    assertThat(server.isStopped())
        .isTrue();
    assertThat(stoppedOn.get()
        .getName())
        .isEqualTo("warden-proxy-stop");
    assertThat(stoppedOn.get()
        .isDaemon())
        .isTrue();
    assertThat(stoppedOn.get()
        .isAlive())
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatOverrunsEndsAtTheThreadPoolStopTimeoutPlusOneSecondAndThrowsNamingThatBound() throws Exception {
    Server server = new Server() {
      @Override
      protected void doStop() throws Exception {
        never.await();
        super.doStop();
      }
    };
    QueuedThreadPool pool = (QueuedThreadPool) server.getThreadPool();
    pool.setStopTimeout(200);
    server.start();
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));
    Duration took = Duration.ofNanos(System.nanoTime() - begun);

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("Failed to stop sandbox proxy server within PT1.2S");
    assertThat(took)
        .isBetween(Duration.ofMillis(1200), Duration.ofMillis(2200));
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatOverrunsItsBoundLeavesNoTcpListenerThatAccepts() throws Exception {
    Server server = stopThatHangsBeforeItsConnectorsStop();
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.start();
    int port = connector.getLocalPort();
    boolean acceptedBefore = accepts(port);

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));
    final boolean acceptsAfter = accepts(port);
    releaseAndAwaitTheStop(server);

    assertThat(acceptedBefore)
        .isTrue();
    assertThat(thrown)
        .hasMessage("Failed to stop sandbox proxy server within PT1.2S");
    assertThat(acceptsAfter)
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatOverrunsItsBoundLeavesNoUnixListenerThatAccepts() throws Exception {
    Server server = stopThatHangsBeforeItsConnectorsStop();
    Path socket = scratch.resolve("proxy.sock");
    UnixDomainServerConnector connector = new UnixDomainServerConnector(server, new HttpConnectionFactory());
    connector.setUnixDomainPath(socket);
    server.addConnector(connector);
    server.start();
    boolean acceptedBefore = accepts(socket);

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));
    final boolean acceptsAfter = accepts(socket);
    releaseAndAwaitTheStop(server);

    assertThat(acceptedBefore)
        .isTrue();
    assertThat(thrown)
        .hasMessage("Failed to stop sandbox proxy server within PT1.2S");
    assertThat(acceptsAfter)
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatOverrunsBeforeTheAcceptorThreadRanLeavesNoTcpListenerThatAccepts() throws Exception {
    CountDownLatch acceptorMayRun = new CountDownLatch(1);
    Server server = stopThatHangsBeforeItsConnectorsStop(acceptorHeldUntil(acceptorMayRun));
    ServerConnector connector = new ServerConnector(server, 1, -1);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.start();
    int port = connector.getLocalPort();
    final boolean acceptsBefore = accepts(port);

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));
    final boolean acceptsAfter = accepts(port);
    acceptorMayRun.countDown();
    releaseAndAwaitTheStop(server);

    assertThat(thrown)
        .hasMessage("Failed to stop sandbox proxy server within PT1.2S");
    assertThat(acceptsBefore)
        .isTrue();
    assertThat(acceptsAfter)
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatOverrunsBeforeTheAcceptorThreadRanLeavesNoUnixListenerThatAccepts() throws Exception {
    CountDownLatch acceptorMayRun = new CountDownLatch(1);
    Server server = stopThatHangsBeforeItsConnectorsStop(acceptorHeldUntil(acceptorMayRun));
    Path socket = scratch.resolve("proxy.sock");
    UnixDomainServerConnector connector = new UnixDomainServerConnector(server, 1, -1, new HttpConnectionFactory());
    connector.setUnixDomainPath(socket);
    server.addConnector(connector);
    server.start();
    final boolean acceptsBefore = accepts(socket);

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));
    final boolean acceptsAfter = accepts(socket);
    acceptorMayRun.countDown();
    releaseAndAwaitTheStop(server);

    assertThat(thrown)
        .hasMessage("Failed to stop sandbox proxy server within PT1.2S");
    assertThat(acceptsBefore)
        .isTrue();
    assertThat(acceptsAfter)
        .isFalse();
  }

  @Test
  void listenerWhoseCloseFailsIsThrownOnceAndTheServerStillStopsWithNothingAccepting() throws Exception {
    IOException closeFailure = new IOException("the listener close failed");
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server) {
      @Override
      public Object getTransport() {
        Channel listening = (Channel) super.getTransport();
        return new Channel() {
          @Override
          public boolean isOpen() {
            return listening.isOpen();
          }

          @Override
          public void close() throws IOException {
            listening.close();
            throw closeFailure;
          }
        };
      }
    };
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.start();
    int port = connector.getLocalPort();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));

    assertThat(thrown)
        .isInstanceOf(UncheckedIOException.class)
        .hasCause(closeFailure);
    assertThat(thrown.getSuppressed())
        .isEmpty();
    assertThat(server.isStopped())
        .isTrue();
    assertThat(accepts(port))
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatHangsAcceptsNothingWhileItIsWaitedFor() throws Exception {
    CountDownLatch stopping = new CountDownLatch(1);
    Server server = new Server() {
      @Override
      protected void doStop() throws Exception {
        stopping.countDown();
        never.await();
        super.doStop();
      }
    };
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.start();
    int port = connector.getLocalPort();
    Thread closing = Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(() -> SandboxProxyServer.stopServer(server)));
    stopping.await(5, TimeUnit.SECONDS);

    boolean acceptsWhileWaitedFor = accepts(port);
    releaseAndAwaitTheStop(server);
    closing.join(Duration.ofSeconds(5));

    assertThat(acceptsWhileWaitedFor)
        .isFalse();
  }

  @Test
  void listenerThatFailsToShutDownIsThrownAndTheServerStillStopsWithNothingAccepting() throws Exception {
    IllegalStateException refusal = new IllegalStateException("the shutdown failed");
    AtomicBoolean refused = new AtomicBoolean();
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server) {
      @Override
      public CompletableFuture<Void> shutdown() {
        if (refused.compareAndSet(false, true)) {
          throw refusal;
        }
        return super.shutdown();
      }
    };
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.start();
    int port = connector.getLocalPort();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));

    assertThat(thrown)
        .isSameAs(refusal);
    assertThat(server.isStopped())
        .isTrue();
    assertThat(accepts(port))
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatOverrunsWhileInterruptedKeepsTheStatusAndLeavesNothingAccepting() throws Exception {
    Server server = stopThatHangsBeforeItsConnectorsStop();
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.start();
    int port = connector.getLocalPort();
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));
    boolean kept = Thread.interrupted();
    final boolean acceptsAfter = accepts(port);
    releaseAndAwaitTheStop(server);

    assertThat(thrown)
        .hasMessage("Failed to stop sandbox proxy server within PT1.2S");
    assertThat(kept)
        .isTrue();
    assertThat(acceptsAfter)
        .isFalse();
  }

  @Test
  void stopThatFailsIsThrownCarryingWhatTheStopThrew() throws Exception {
    IllegalStateException stopFailure = new IllegalStateException("the stop failed");
    Server server = new Server() {
      @Override
      protected void doStop() {
        throw stopFailure;
      }
    };
    server.start();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.stopServer(server));

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class)
        .hasCause(stopFailure);
  }

  @Test
  @Timeout(value = 10, threadMode = ThreadMode.SEPARATE_THREAD)
  void stopThatNeverReturnsEndsTheWaitAtItsBoundAndKeepsTheInterrupt() {
    Thread stopping = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          try {
            never.await();
          } catch (InterruptedException _) {
            Thread.currentThread()
                .interrupt();
          }
        });
    Thread.currentThread()
        .interrupt();
    long begun = System.nanoTime();

    boolean ended = SandboxProxyServer.joinThroughInterrupts(stopping, Duration.ofMillis(300));
    Duration took = Duration.ofNanos(System.nanoTime() - begun);

    assertThat(Thread.interrupted())
        .isTrue();
    assertThat(ended)
        .isFalse();
    assertThat(took)
        .isGreaterThanOrEqualTo(Duration.ofMillis(300));
  }

  private Server stopThatHangsBeforeItsConnectorsStop() {
    return stopThatHangsBeforeItsConnectorsStop(new QueuedThreadPool());
  }

  private Server stopThatHangsBeforeItsConnectorsStop(QueuedThreadPool pool) {
    Server server = new Server(pool) {
      @Override
      protected void doStop() throws Exception {
        never.await();
        super.doStop();
      }
    };
    pool.setStopTimeout(200);
    return server;
  }

  private static QueuedThreadPool acceptorHeldUntil(CountDownLatch acceptorMayRun) {
    return new QueuedThreadPool() {
      @Override
      public void execute(Runnable job) {
        if (!job.getClass()
            .getName()
            .endsWith("$Acceptor")) {
          super.execute(job);
          return;
        }
        super.execute(() -> {
          try {
            acceptorMayRun.await();
          } catch (InterruptedException _) {
            Thread.currentThread()
                .interrupt();
          }
          job.run();
        });
      }
    };
  }

  private void releaseAndAwaitTheStop(Server server) throws InterruptedException {
    never.countDown();
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (!server.isStopped() && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(10);
    }
  }

  private static boolean accepts(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }

  private static boolean accepts(Path socket) {
    try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      return probe.connect(UnixDomainSocketAddress.of(socket));
    } catch (IOException refused) {
      return false;
    }
  }
}
