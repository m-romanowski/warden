package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyServerDiagnosticsTest {

  private final List<Throwable> uncaught = new CopyOnWriteArrayList<>();
  private Thread.UncaughtExceptionHandler handlerBefore;

  @BeforeEach
  void catchWhatThreadsHandOver() {
    handlerBefore = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));
  }

  @AfterEach
  void restoreTheHandler() {
    Thread.setDefaultUncaughtExceptionHandler(handlerBefore);
  }

  static Stream<Arguments> deniedRequestsAndConsumerFailures() {
    return Stream.of(
        "GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
        "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"
    )
        .flatMap(request -> Stream.of(
        Arguments.of(request, new IllegalStateException("report refused")),
        Arguments.of(request, new StubError()),
        Arguments.of(request, new CheckedFailure("a consumer written in Kotlin may throw this"))
    ));
  }

  @ParameterizedTest
  @MethodSource("deniedRequestsAndConsumerFailures")
  void deniedRequestIsAnswered403WhateverTheConsumerThrowsAndTheFailureReachesTheThreadsHandler(
      String request,
      Throwable reportFailure
  ) throws Exception {
    try (SandboxProxyServer proxy = SandboxProxyServer.start(List.of(), Optional.empty(), "test", refusingDecisions(reportFailure))) {
      assertThat(firstLineAnsweredTo(proxy.port(), request))
          .contains("403");
    }

    assertThat(uncaught)
        .containsExactly(reportFailure);
  }

  @ParameterizedTest
  @ValueSource(strings = {"GET /path HTTP/1.0\r\n\r\n", "GET /path HTTP/1.1\r\nHost:\r\n\r\n", "GET /path HTTP/1.1\r\n\r\n"})
  void requestWithNoHostIsAnsweredTheSameWhetherOrNotTheConsumerFails(String request) throws Exception {
    List<String> quiet = new CopyOnWriteArrayList<>();
    String control;
    try (SandboxProxyServer proxy = SandboxProxyServer.start(List.of(), Optional.empty(), "test", quiet::add)) {
      control = firstLineAnsweredTo(proxy.port(), request);
    }
    String answered;
    try (SandboxProxyServer proxy = SandboxProxyServer.start(List.of(), Optional.empty(), "test",
        refusingDecisions(new IllegalStateException("report refused")))) {
      answered = firstLineAnsweredTo(proxy.port(), request);
    }

    assertThat(answered)
        .isEqualTo(control)
        .doesNotContain("no answer");
  }

  @Test
  void requestJettyHandsOverWithNoHostAtAllIsAnswered403WhenTheConsumerFails() throws Exception {
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    Consumer<String> reports = new UnattendedDiagnostics(refusingDecisions(new IllegalStateException("report refused")));
    server.setHandler(new Handler.Wrapper(new SandboxForwardProxyHandler(List.of(), Optional.empty(), "test",
        server.getThreadPool(), reports)) {
      @Override
      public boolean handle(Request request, Response response, Callback callback) throws Exception {
        return super.handle(new Request.Wrapper(request) {
          @Override
          public HttpURI getHttpURI() {
            return HttpURI.build()
                .path("/path")
                .asImmutable();
          }
        }, response, callback);
      }
    });
    server.start();
    try {
      assertThat(firstLineAnsweredTo(connector.getLocalPort(), "GET /path HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
          .contains("403");
    } finally {
      server.stop();
    }

    assertThat(uncaught)
        .hasSize(1);
  }

  @Test
  void connectIsReportedOnceThroughItsResolvedDecision() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    try (SandboxProxyServer proxy = SandboxProxyServer.start(List.of(), Optional.empty(), "test", reported::add)) {
      firstLineAnsweredTo(proxy.port(), "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n");
    }

    assertThat(reported)
        .filteredOn(message -> message.contains("decision="))
        .containsExactly("CONNECT 127.0.0.1:9 decision=DENY");
  }

  @Test
  void connectDestinationCheckGivesItsAnswerWhenTheConsumerFails() {
    SandboxConnectHandler handler = new SandboxConnectHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) {
        return false;
      }
    }, List.of(), Optional.empty(), "test", new UnattendedDiagnostics(refusingDecisions(new IllegalStateException("report refused"))));

    assertThat(handler.validateDestination("127.0.0.1", 9))
        .isFalse();
    assertThat(uncaught)
        .hasSize(1);
  }

  private static Consumer<String> refusingDecisions(Throwable failure) {
    return message -> {
      if (message.contains("decision=")) {
        if (failure instanceof CheckedFailure checked) {
          checked.throwUndeclared();
        }
        if (failure instanceof Error error) {
          throw error;
        }
        throw (RuntimeException) failure;
      }
    };
  }

  private static String firstLineAnsweredTo(int port, String request) throws IOException {
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), port)) {
      client.setSoTimeout(4000);
      client.getOutputStream()
          .write(request.getBytes(StandardCharsets.US_ASCII));
      client.getOutputStream()
          .flush();
      byte[] answer = new byte[64];
      try {
        int read = client.getInputStream()
            .read(answer);
        return read < 0 ? "closed" : new String(answer, 0, read, StandardCharsets.ISO_8859_1)
            .lines()
            .findFirst()
            .orElse("");
      } catch (SocketTimeoutException quiet) {
        return "no answer in 4 s";
      }
    }
  }
}
