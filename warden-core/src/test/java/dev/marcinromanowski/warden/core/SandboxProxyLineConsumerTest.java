package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

class SandboxProxyLineConsumerTest {

  private final List<Throwable> uncaught = new CopyOnWriteArrayList<>();
  private Thread.UncaughtExceptionHandler handlerBefore;

  @BeforeEach
  void catchWhatThreadsHandOver() throws IOException {
    NowhereResolver.requireNothingListens();
    handlerBefore = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));
  }

  @AfterEach
  void restoreTheHandler() {
    Thread.setDefaultUncaughtExceptionHandler(handlerBefore);
  }

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("requestsAndConsumerFailures")
  void answersEveryRequestAsItDoesForaQuietConsumerWhateverTheLineConsumerThrows(
      ProxyConnector connector,
      String request,
      Throwable failure,
      @TempDir Path socketDirectory
  ) throws Exception {
    String quiet = firstLine(connector, socketDirectory, request, line -> {
    });
    String failing = firstLine(connector, socketDirectory, request, line -> {
      if (!line.startsWith("proxy ")) {
        thrown(failure);
      }
    });

    assertThat(failing)
        .startsWith("HTTP/1.1 ")
        .isEqualTo(quiet);
  }

  static Stream<Arguments> requestsAndConsumerFailures() {
    List<String> requests = List.of(
        "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n",
        "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n",
        "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
        "GET http://allowed.example:99999/ HTTP/1.0\r\n\r\n",
        "GET /path HTTP/1.1\r\n\r\n"
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .flatMap(request -> consumerFailures()
                .map(failure -> Arguments.of(connector, request, failure))));
  }

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("loopbackRequestsAndConsumerFailures")
  void refusesLoopbackTargetAsPrivateForQuietAndForaThrowingLineConsumer(
      ProxyConnector connector,
      String request,
      String refusedLine,
      Throwable failure,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> quietLines = new CopyOnWriteArrayList<>();
    List<String> failingLines = new CopyOnWriteArrayList<>();
    String quiet = firstLine(connector, socketDirectory, request, quietLines::add, new SandboxSocketAddressResolver());
    String failing = firstLine(connector, socketDirectory, request, line -> {
      failingLines.add(line);
      if (!line.startsWith("proxy ")) {
        thrown(failure);
      }
    }, new SandboxSocketAddressResolver());

    assertThat(List.of(quiet, failing))
        .containsOnly("HTTP/1.1 502 Bad Gateway");
    assertThat(quietLines)
        .contains(refusedLine);
    assertThat(failingLines)
        .contains(refusedLine);
  }

  static Stream<Arguments> loopbackRequestsAndConsumerFailures() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                Arguments.of(connector, "GET http://127.0.0.2:9/ HTTP/1.1\r\nHost: 127.0.0.2:9\r\n\r\n",
                    "HTTP GET http://127.0.0.2:9/ refused=private-or-local-address 127.0.0.2"),
                Arguments.of(connector, "CONNECT 127.0.0.2:9 HTTP/1.1\r\nHost: 127.0.0.2:9\r\n\r\n",
                    "CONNECT 127.0.0.2:9 refused=private-or-local-address 127.0.0.2")
            )
            .flatMap(request -> consumerFailures()
                .map(failure -> Arguments.of(request.get()[0], request.get()[1], request.get()[2], failure))));
  }

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("deniedRequestsAndConsumerFailures")
  void handsTheLineConsumersFailureForaDeniedRequestToTheThreadsHandlerOnce(
      ProxyConnector connector,
      String request,
      Throwable failure,
      @TempDir Path socketDirectory
  ) throws Exception {
    String answered = firstLine(connector, socketDirectory, request, line -> {
      if (line.contains("decision=")) {
        thrown(failure);
      }
    });

    assertThat(answered)
        .startsWith("HTTP/1.1 403 ");
    assertThat(uncaught)
        .containsExactly(failure);
  }

  static Stream<Arguments> deniedRequestsAndConsumerFailures() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n",
                "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n"
            )
            .flatMap(request -> consumerFailures()
                .map(failure -> Arguments.of(connector, request, failure))));
  }

  @ParameterizedTest(name = "{0} {1} {3}")
  @MethodSource("targetlessRequestsAndConsumerFailures")
  void handsTheLineConsumersFailureForaRequestWithoutaTargetToTheThreadsHandlerOnce(
      ProxyConnector connector,
      String request,
      String answer,
      Throwable failure,
      @TempDir Path socketDirectory
  ) throws Exception {
    String answered = firstLine(connector, socketDirectory, request, line -> {
      if (line.contains(" refused=")) {
        thrown(failure);
      }
    });

    assertThat(answered)
        .isEqualTo(answer);
    assertThat(uncaught)
        .containsExactly(failure);
  }

  static Stream<Arguments> targetlessRequestsAndConsumerFailures() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                Arguments.of(connector, "GET /path HTTP/1.1\r\n\r\n", "HTTP/1.1 400 Bad Request"),
                Arguments.of(connector, "GET /path HTTP/1.0\r\n\r\n",
                    connector == ProxyConnector.TCP ? "HTTP/1.1 403 Forbidden" : "HTTP/1.1 400 Bad Request")
            )
            .flatMap(request -> consumerFailures()
                .map(failure -> Arguments.of(request.get()[0], request.get()[1], request.get()[2], failure))));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(ProxyConnector.class)
  void releasesTheListenerWhenTheStartLineFailsWhateverTheConsumerThrows(ProxyConnector connector, @TempDir Path socketDirectory) {
    List<String> listeners = new ArrayList<>();
    List<Throwable> thrown = new ArrayList<>();
    List<Throwable> failures = consumerFailures()
        .toList();
    for (Throwable failure : failures) {
      thrown.add(catchThrowable(() -> connector.start(socketDirectory, List.of(), Optional.empty(), line -> {
        if (line.startsWith("proxy started ")) {
          listeners.add(line);
          thrown(failure);
        }
      }, NowhereResolver.resolver())));
    }

    assertThat(thrown)
        .containsExactlyElementsOf(failures);
    assertThat(listeners)
        .hasSize(failures.size())
        .noneMatch(line -> listening(connector, socketDirectory, line));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("requestsOnEitherConnector")
  void answersEveryRequestAsItDoesForaQuietConsumerWhenTheThreadsHandlerItselfThrows(
      ProxyConnector connector,
      String request,
      @TempDir Path socketDirectory
  ) throws Exception {
    String quiet = firstLine(connector, socketDirectory, request, line -> {
    });
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {
      throw new IllegalStateException("a handler that fails itself");
    });
    String failing = firstLine(connector, socketDirectory, request, line -> {
      if (!line.startsWith("proxy ")) {
        throw new IllegalStateException("a consumer that refuses the line");
      }
    });

    assertThat(failing)
        .startsWith("HTTP/1.1 ")
        .isEqualTo(quiet);
  }

  static Stream<Arguments> requestsOnEitherConnector() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n",
                "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n",
                "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                "GET /path HTTP/1.1\r\n\r\n"
            )
            .map(request -> Arguments.of(connector, request)));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(ProxyConnector.class)
  void throwsTheConsumersFailureItselfWhenTheStartAndTheStopLineFailWithTheSameInstance(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) {
    IllegalStateException failure = new IllegalStateException("a consumer that refuses every line the same way");
    List<String> listeners = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> connector.start(socketDirectory, List.of(), Optional.empty(), line -> {
      if (line.startsWith("proxy started ")) {
        listeners.add(line);
      }
      throw failure;
    }, NowhereResolver.resolver()));

    assertThat(thrown)
        .isSameAs(failure)
        .hasNoSuppressedExceptions();
    assertThat(listeners)
        .singleElement()
        .matches(line -> !listening(connector, socketDirectory, line));
  }

  private static Stream<Throwable> consumerFailures() {
    return Stream.of(
        new IllegalStateException("a consumer that refuses the line"), new LinkageError("a consumer that fails with an error"),
        new IOException("a consumer that throws a checked exception it never declared")
    );
  }

  private static boolean listening(ProxyConnector connector, Path socketDirectory, String startLine) {
    try {
      if (connector == ProxyConnector.TCP) {
        int port = Integer.parseInt(startLine.substring(startLine.indexOf("port=") + "port=".length()));
        try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
          return probe.isConnected();
        }
      }
      Path socket = socketDirectory.resolve(ProxyConnector.PROXY_SOCKET);
      try (SelectingUnixSocket probe = SelectingUnixSocket.connect(socket, Duration.ofSeconds(1))) {
        return probe != null;
      }
    } catch (IOException refused) {
      return false;
    }
  }

  private static String firstLine(ProxyConnector connector, Path socketDirectory, String request, Consumer<String> diagnostics)
      throws Exception {
    return firstLine(connector, socketDirectory, request, diagnostics, NowhereResolver.resolver());
  }

  private static String firstLine(ProxyConnector connector, Path socketDirectory, String request, Consumer<String> diagnostics,
      SocketAddressResolver upstreamResolver) throws Exception {
    List<NetworkRule> rules = List.of(
        new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"), NetworkRule.allowHost("*", "every other host")
    );
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, rules, Optional.empty(), diagnostics, upstreamResolver);
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(request);
      String head = conversation.readHead();
      return head.isEmpty() ? "nothing" : head.substring(0, head.indexOf("\r\n"));
    }
  }

  private static void thrown(Throwable failure) {
    SandboxProxyLineConsumerTest.<RuntimeException>undeclared(failure);
  }

  @SuppressWarnings("unchecked")
  private static <E extends Throwable> void undeclared(Throwable failure) throws E {
    throw (E) failure;
  }
}
