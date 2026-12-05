package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.internal.HttpConnection;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;

class AnswerEndEndPointTest {

  private final AtomicInteger closes = new AtomicInteger();
  private final AtomicInteger shutdowns = new AtomicInteger();
  private final AtomicBoolean outputShut = new AtomicBoolean(true);
  private final AtomicBoolean open = new AtomicBoolean(true);
  private final AtomicReference<Connection> connection = new AtomicReference<>();
  private final EndPoint inner = (EndPoint) Proxy.newProxyInstance(
      EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
        switch (method.getName()) {
          case "close" -> closes.incrementAndGet();
          case "shutdownOutput" -> shutdowns.incrementAndGet();
          case "isOutputShutdown" -> {
            return outputShut.get();
          }
          case "isOpen" -> {
            return open.get();
          }
          case "getConnection" -> {
            return connection.get();
          }
          case "fill" -> {
            return 0;
          }
          default -> {
            return method.getReturnType() == boolean.class ? false : null;
          }
        }
        return null;
      }
  );
  private final Utf8HostEndPoint endPoint = new Utf8HostEndPoint(
      inner, Runnable::run, WrappedEndPoints.STARTED, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110)
  );

  private void answering() {
    connection.set(new HttpConnection(new HttpConfiguration(), new ServerConnector(new Server()), inner));
  }

  private void tunnelling() {
    connection.set((Connection) Proxy.newProxyInstance(
        Connection.class.getClassLoader(), new Class<?>[] {Connection.class},
        (self, method, arguments) -> method.getReturnType() == boolean.class ? false : null
    ));
  }

  private List<Object> outcome() {
    return List.of(shutdowns.get(), closes.get(), endPoint.writes()
        .endedHereAt()
        .isPresent());
  }

  @Test
  void drainsaConnectionWhoseAnswerShutTheOutputAndCountsItEndedHere() {
    answering();

    endPoint.drainOnceTheAnswerShutTheOutput();

    assertThat(outcome())
        .containsExactly(1, 0, true);
  }

  @Test
  void leavesaTunnelWhoseOutputIsShutToItsTunnel() {
    tunnelling();

    endPoint.drainOnceTheAnswerShutTheOutput();

    assertThat(outcome())
        .containsExactly(0, 0, false);
  }

  @Test
  void leavesaConnectionWhoseOutputIsStillOpenAlone() {
    answering();
    outputShut.set(false);

    endPoint.drainOnceTheAnswerShutTheOutput();

    assertThat(outcome())
        .containsExactly(0, 0, false);
  }

  @Test
  void leavesaConnectionWithaPendingWriteAlone() {
    answering();
    endPoint.write(Callback.NOOP, ByteBuffer.wrap(new byte[1]));

    endPoint.drainOnceTheAnswerShutTheOutput();

    assertThat(outcome())
        .containsExactly(0, 0, false);
  }

  @Test
  void leavesaClosedEndPointAlone() {
    answering();
    open.set(false);

    endPoint.drainOnceTheAnswerShutTheOutput();

    assertThat(outcome())
        .containsExactly(0, 0, false);
  }

  @Test
  void startsNoSecondDrain() {
    answering();
    endPoint.drainOnceTheAnswerShutTheOutput();

    endPoint.drainOnceTheAnswerShutTheOutput();
    endPoint.close(null);

    assertThat(outcome())
        .containsExactly(1, 0, true);
  }
}
