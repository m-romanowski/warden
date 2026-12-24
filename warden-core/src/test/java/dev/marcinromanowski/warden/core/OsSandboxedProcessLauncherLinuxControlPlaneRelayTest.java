package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxControlPlaneRelayTest {

  private static final Duration READY_TIMEOUT = Duration.ofSeconds(30);
  private static final Duration POLL_INTERVAL = Duration.ofMillis(100);
  private static final Duration READ_TIMEOUT = Duration.ofSeconds(5);
  private static final Duration LONG_READ_TIMEOUT = Duration.ofSeconds(10);
  private static final int SANDBOX_CONTROL_PLANE_PORT = 9876;
  private static final URI CONTROL_PLANE_HINT = URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT);
  private static final int BRIDGED_CONNECTIONS = SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS;
  private static final int NEVER = 0;
  private static final int PAYLOAD_IDLE_SECONDS = 2;
  private static final Duration CALLER_IDLE = Duration.ofSeconds(10);
  private static final Duration BRIDGE_SETTLED = Duration.ofSeconds(3);
  private static final Duration LONGER_THAN_THE_PAYLOAD_IDLE = Duration.ofMillis(2500);
  private static final int PAYLOAD_LISTENS_AFTER_SECONDS = 8;
  private static final int SEQUENTIAL_REQUESTS = 14;
  private static final int ECHO_REQUESTS = 9;
  private static final int KEPT_CALLERS_AFTER_CLOSE = 8;
  private static final int READERS_TO_THE_END = 10;
  private static final int ABANDONED_CALLERS = 20;
  private static final Duration ABANDONED_AFTER = Duration.ofMillis(500);
  private static final Duration PAST_THE_PAIRING_WAIT = SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT.plusSeconds(1);
  private static final int SHORT_REQUESTS = 50;
  private static final Duration SHORT_REQUEST_GAP = Duration.ofMillis(600);
  private static final String SLOW_PATH = "slow";
  private static final double SLOW_ANSWER_SECONDS = 1.5;
  private static final int MORE_THAN_THE_DEFAULT = 20;
  private static final Duration NEXT_CALLER_WAITS = Duration.ofSeconds(1);
  private static final Duration GAVE_UP_AFTER = Duration.ofMillis(200);
  private static final Duration INSIDE_THE_OPEN_WINDOW = Duration.ofMillis(50);
  private static final Duration PAST_THE_OPEN_WINDOW = Duration.ofSeconds(1);
  private static final long NEXT_KEPT_CALLER_AT_MOST_MILLIS = 4500L;
  private static final long LONGER_THAN_A_FREE_CONNECTION_TAKES_MILLIS = 500L;
  private static final int SESSIONS_LEFT_BEHIND = 4;
  private static final Duration RELEASED = SandboxTimeouts.DEFAULT_CONTROL_PLANE_RELAY_DRAIN.plusSeconds(5);
  private static final String GREETING_FROM_THE_SOCKET = "through-the-socket";
  private static final String SOCKET_CLIENT_CONNECTED = "SOCKET-CLIENT-CONNECTED";
  private static final String BESIDE_A_SERVER = "greet-beside-a-server";
  private static final String FAREWELL = "bye\n";
  private static final String LET_GO = "let-go";
  private static final String LETS_GO = "SOCKET-CLIENT-LETS-GO";
  private static final int SILENT_CONNECTIONS = 30;
  private static final int POLLS_THAT_GIVE_UP = 20;
  private static final Duration SHORT_PAIRING_WAIT = Duration.ofSeconds(2);
  private static final String ANSWERER_LISTENING = "ANSWERER-LISTENING";
  private static final String FLOODER_LISTENING = "FLOODER-LISTENING";
  private static final String WROTE = "WROTE";
  private static final Pattern WROTE_BYTES = Pattern.compile("(?m)^" + WROTE + " bytes=(\\d+)$");
  private static final int BRIDGED_ANSWER_BYTES = 64 * 1024;
  private static final Duration BRIDGE_PASSED_THE_ANSWER_ON = Duration.ofSeconds(1);
  private static final Duration SLOW_CALLER_STARTS_AFTER = Duration.ofSeconds(1);
  private static final String PAIRING_THREAD = "warden-sandbox-control-plane-relay-pairing";
  private static final String BLOCKED = "BLOCKED";
  private static final String FLOODER = String.join("\n", List.of(
      "import socket, sys, threading",
      "def serve(connection):",
      "    if not connection.recv(1):",
      "        connection.close()",
      "        return",
      "    connection.settimeout(1)",
      "    try:",
      "        while True:",
      "            connection.sendall(b\"x\" * 65536)",
      "    except socket.timeout:",
      "        print(\"" + BLOCKED + "\", flush=True)",
      "    forever = threading.Event()",
      "    forever.wait()",
      "listener = socket.socket()",
      "listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
      "listener.bind((\"127.0.0.1\", int(sys.argv[1])))",
      "listener.listen(16)",
      "print(\"" + FLOODER_LISTENING + "\", flush=True)",
      "while True:",
      "    connection = listener.accept()[0]",
      "    serving = threading.Thread(target=serve, args=(connection,), daemon=True)",
      "    serving.start()"
  )) + "\n";
  private static final String SOCKET_CLIENT = String.join("\n", List.of(
      "import os, socket, sys, threading, time",
      "path = \"" + AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/" + BwrapSessionPaths.CONTROL_SOCKET_FILE_NAME + "\"",
      "def connect():",
      "    client = socket.socket(socket.AF_UNIX)",
      "    client.connect(path)",
      "    return client",
      "def answer_and_hang_up(connection):",
      "    if connection.recv(65536):",
      "        connection.sendall(b\"" + FAREWELL.strip() + "\\n\")",
      "    connection.close()",
      "def accept():",
      "    while True:",
      "        accepted = listener.accept()[0]",
      "        serving = threading.Thread(target=answer_and_hang_up, args=(accepted,), daemon=True)",
      "        serving.start()",
      "if sys.argv[2] != \"" + BESIDE_A_SERVER + "\":",
      "    listener = socket.socket()",
      "    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
      "    listener.bind((\"127.0.0.1\", int(sys.argv[1])))",
      "    listener.listen(16)",
      "    accepting = threading.Thread(target=accept, daemon=True)",
      "    accepting.start()",
      "def open_and_close():",
      "    while True:",
      "        try:",
      "            client = connect()",
      "            client.close()",
      "        except OSError:",
      "            time.sleep(0.01)",
      "time.sleep(1)",
      "if sys.argv[2] == \"hold-silent\":",
      "    held = [connect() for each in range(" + SILENT_CONNECTIONS + ")]",
      "    print(\"" + SOCKET_CLIENT_CONNECTED + "\", flush=True)",
      "    while not os.path.exists(os.path.join(os.path.dirname(sys.argv[0]), \"" + LET_GO + "\")):",
      "        time.sleep(0.05)",
      "    for client in held:",
      "        client.close()",
      "    print(\"" + LETS_GO + "\", flush=True)",
      "    time.sleep(300)",
      "if sys.argv[2].startswith(\"greet\"):",
      "    client = connect()",
      "    client.sendall(b\"" + GREETING_FROM_THE_SOCKET + "\")",
      "    print(\"" + SOCKET_CLIENT_CONNECTED + "\", flush=True)",
      "    time.sleep(300)",
      "if sys.argv[2] == \"answer-and-exit\":",
      "    client = connect()",
      "    print(\"" + SOCKET_CLIENT_CONNECTED + "\", flush=True)",
      "    client.recv(1)",
      "    client.settimeout(1)",
      "    written = 0",
      "    try:",
      "        while True:",
      "            written += client.send(b\"x\" * 65536)",
      "    except socket.timeout:",
      "        client.close()",
      "    print(\"" + WROTE + " bytes=%d\" % written, flush=True)",
      "    sys.exit(0)",
      "for worker in range(4):",
      "    opening = threading.Thread(target=open_and_close, daemon=True)",
      "    opening.start()",
      "print(\"" + SOCKET_CLIENT_CONNECTED + "\", flush=True)",
      "time.sleep(300)"
  )) + "\n";
  private static final String ANSWERER = String.join("\n", List.of(
      "import socket, sys, threading, time",
      "answered = threading.Event()",
      "def serve(connection):",
      "    if connection.recv(1):",
      "        connection.sendall(b\"x\" * " + BRIDGED_ANSWER_BYTES + ")",
      "        connection.close()",
      "        answered.set()",
      "def accept():",
      "    while True:",
      "        connection = listener.accept()[0]",
      "        serving = threading.Thread(target=serve, args=(connection,), daemon=True)",
      "        serving.start()",
      "listener = socket.socket()",
      "listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
      "listener.bind((\"127.0.0.1\", int(sys.argv[1])))",
      "listener.listen(16)",
      "accepting = threading.Thread(target=accept, daemon=True)",
      "accepting.start()",
      "print(\"" + ANSWERER_LISTENING + "\", flush=True)",
      "answered.wait()",
      "time.sleep(" + BRIDGE_PASSED_THE_ANSWER_ON.toSeconds() + ")",
      "print(\"" + WROTE + " bytes=" + BRIDGED_ANSWER_BYTES + "\", flush=True)"
  )) + "\n";
  private static final String HALF_CLOSERS_ANSWER = "bye\n";
  private static final int TRICKLED_BYTES = 30;
  private static final Duration TRICKLE_GAP = Duration.ofMillis(100);
  private static final String HALF_CLOSER_LISTENING = "HALF-CLOSER-LISTENING";
  private static final String AFTER_HALF_CLOSE = "AFTER-HALF-CLOSE";
  private static final Pattern AFTER_HALF_CLOSE_BYTES = Pattern.compile("(?m)^" + AFTER_HALF_CLOSE + " bytes=(\\d+)$");
  private static final String SENT_AFTER_THE_PAYLOADS_END = "after\n";
  private static final String GREETER_LISTENING = "GREETER-LISTENING";
  private static final String GREETING = "hello\n";
  private static final String GREETER = String.join("\n", List.of(
      "import socket, sys, threading",
      "def serve(connection):",
      "    connection.sendall(b\"" + GREETING.strip() + "\\n\")",
      "    line = b\"\"",
      "    while not line.endswith(b\"\\n\"):",
      "        chunk = connection.recv(1)",
      "        if not chunk:",
      "            connection.close()",
      "            return",
      "        line += chunk",
      "    connection.sendall(b\"pong \" + line)",
      "    connection.close()",
      "listener = socket.socket()",
      "listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
      "listener.bind((\"127.0.0.1\", int(sys.argv[1])))",
      "listener.listen(16)",
      "print(\"" + GREETER_LISTENING + "\", flush=True)",
      "while True:",
      "    connection = listener.accept()[0]",
      "    serving = threading.Thread(target=serve, args=(connection,), daemon=True)",
      "    serving.start()"
  )) + "\n";
  private static final String HALF_CLOSER = String.join("\n", List.of(
      "import socket, sys, threading",
      "def serve(connection):",
      "    line = b\"\"",
      "    while not line.endswith(b\"\\n\"):",
      "        chunk = connection.recv(1)",
      "        if not chunk:",
      "            connection.close()",
      "            return",
      "        line += chunk",
      "    connection.sendall(b\"bye\\n\")",
      "    connection.shutdown(socket.SHUT_WR)",
      "    rest = b\"\"",
      "    connection.settimeout(3)",
      "    try:",
      "        while True:",
      "            chunk = connection.recv(4096)",
      "            if not chunk:",
      "                break",
      "            rest += chunk",
      "    except socket.timeout:",
      "        pass",
      "    print(\"" + AFTER_HALF_CLOSE + " bytes=%d\" % len(rest), flush=True)",
      "    connection.close()",
      "listener = socket.socket()",
      "listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
      "listener.bind((\"127.0.0.1\", int(sys.argv[1])))",
      "listener.listen(16)",
      "print(\"" + HALF_CLOSER_LISTENING + "\", flush=True)",
      "while True:",
      "    connection = listener.accept()[0]",
      "    serving = threading.Thread(target=serve, args=(connection,), daemon=True)",
      "    serving.start()"
  )) + "\n";
  private static final String CLOSER_LISTENING = "CLOSER-LISTENING";
  private static final String CLOSED = "CLOSED";
  private static final String CLOSER = String.join("\n", List.of(
      "import socket, sys",
      "listener = socket.socket()",
      "listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
      "listener.bind((\"127.0.0.1\", int(sys.argv[1])))",
      "listener.listen(16)",
      "print(\"" + CLOSER_LISTENING + "\", flush=True)",
      "while True:",
      "    listener.accept()[0].close()",
      "    print(\"" + CLOSED + "\", flush=True)"
  )) + "\n";
  private static final String LISTENING = "LISTENING";
  private static final String ECHO_LISTENING = "ECHO-LISTENING";
  private static final Pattern CONTENT_LENGTH = Pattern.compile("(?im)^content-length:\\s*(\\d+)\\s*$");
  private static final String SERVER = String.join("\n", List.of(
      "import http.server, sys, time",
      "port, idle, delay = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])",
      "start = time.monotonic()",
      "def note(*words):",
      "    sys.stdout.write(\"PAYLOAD %.3f %s\\n\" % (time.monotonic() - start, \" \".join(str(w) for w in words)))",
      "    sys.stdout.flush()",
      "class Handler(http.server.BaseHTTPRequestHandler):",
      "    protocol_version = \"HTTP/1.1\"",
      "    timeout = idle if idle > 0 else None",
      "    def setup(self):",
      "        http.server.BaseHTTPRequestHandler.setup(self)",
      "        note(\"OPEN\", self.client_address[1])",
      "    def finish(self):",
      "        note(\"CLOSE\", self.client_address[1])",
      "        http.server.BaseHTTPRequestHandler.finish(self)",
      "    def do_GET(self):",
      "        note(\"GET\", self.client_address[1], self.path)",
      "        if \"" + SLOW_PATH + "\" in self.path:",
      "            time.sleep(" + SLOW_ANSWER_SECONDS + ")",
      "        body = b\"pong \" + self.path.encode()",
      "        self.send_response(200)",
      "        self.send_header(\"Content-Length\", str(len(body)))",
      "        self.end_headers()",
      "        self.wfile.write(body)",
      "    def log_message(self, *args):",
      "        pass",
      "time.sleep(delay)",
      "http.server.ThreadingHTTPServer.request_queue_size = " + SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS,
      "server = http.server.ThreadingHTTPServer((\"127.0.0.1\", port), Handler)",
      "note(\"" + LISTENING + "\")",
      "server.serve_forever()"
  )) + "\n";

  @Test
  void everyBridgedConnectionHoldsAnOpenPayloadConnectionBeforeAnyCallerArrives(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      Thread.sleep(BRIDGE_SETTLED.toMillis());
      int opened = session.payloadEvents("OPEN");
      int closed = session.payloadEvents("CLOSE");
      int served = session.payloadEvents("GET");
      RelayExchange control = session.closingRequest("control", Duration.ZERO, READ_TIMEOUT);
      session.report("h1", List.of(control), "before any caller opened=" + opened + " closed=" + closed + " served=" + served);

      assertThat(List.of(opened, closed, served))
          .containsExactly(BRIDGED_CONNECTIONS, 0, 0);
      assertThat(control.outcome())
          .isEqualTo(RelayOutcome.ANSWERED);
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_CONTROL_PLANE_CONNECTIONS, SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS,
      MORE_THAN_THE_DEFAULT, SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS})
  void asManyCallersAsTheSessionIsGivenAreServedAtOnceAndTheNextOneWaitsAndGetsItsTurn(int connections, @TempDir Path temp)
      throws Exception {
    try (Session session = Session.http(temp, NEVER, 0, SandboxLimits.defaults()
        .withControlPlaneConnections(connections))) {
      session.awaitListening();
      session.awaitPayloadEvents("OPEN", connections);
      Thread.sleep(BRIDGE_SETTLED.toMillis());
      final int openedBeforeAnyCaller = session.payloadEvents("OPEN");
      List<KeptConnection> kept = new ArrayList<>();
      List<Long> sent = new ArrayList<>();
      List<RelayExchange> atOnce = new ArrayList<>();
      boolean waited;
      RelayExchange next;
      try {
        for (int caller = 1; caller <= connections; caller++) {
          KeptConnection connection = session.keptConnection();
          kept.add(connection);
          sent.add(session.millisSinceLaunch());
          connection.send(SLOW_PATH + "-" + caller);
        }
        session.awaitPayloadEvents("GET", connections);
        KeptConnection last = session.keptConnection();
        kept.add(last);
        final long lastSent = session.millisSinceLaunch();
        last.send("next");
        for (int caller = 1; caller <= connections; caller++) {
          atOnce.add(kept.get(caller - 1)
              .answer(SLOW_PATH + "-" + caller, sent.get(caller - 1)));
        }
        waited = last.getsNoByteFor(NEXT_CALLER_WAITS);
        kept.getFirst()
            .close();
        next = last.answer("next", lastSent);
      } finally {
        kept.forEach(KeptConnection::close);
      }
      List<RelayExchange> all = new ArrayList<>(atOnce);
      all.add(next);
      session.report("given-" + connections, all, "opened before any caller=" + openedBeforeAnyCaller + " next waited=" + waited);

      assertThat(openedBeforeAnyCaller)
          .isEqualTo(connections);
      assertThat(atOnce)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED)
          .hasSize(connections);
      assertThat(waited)
          .isTrue();
      assertThat(next.outcome())
          .isEqualTo(RelayOutcome.ANSWERED);
    }
  }

  @Test
  void bridgedConnectionsThePayloadClosedWhileIdleAreDiscardedAndEverySequentialRequestIsAnswered(@TempDir Path temp)
      throws Exception {
    try (Session session = Session.http(temp, PAYLOAD_IDLE_SECONDS, 0)) {
      session.awaitListening();
      Thread.sleep(CALLER_IDLE.toMillis());
      String idle = "during the idle opened=" + session.payloadEvents("OPEN") + " closed=" + session.payloadEvents("CLOSE");
      List<RelayExchange> exchanges = session.sequentialClosingRequests("idle-closing", SEQUENTIAL_REQUESTS);
      session.report("h2", exchanges, idle);

      assertThat(exchanges)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED)
          .hasSize(SEQUENTIAL_REQUESTS);
    }
  }

  @Test
  void payloadThatKeepsIdleConnectionsOpenAnswersEverySequentialRequestAfterTheSameIdle(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      Thread.sleep(CALLER_IDLE.toMillis());
      String idle = "during the idle opened=" + session.payloadEvents("OPEN") + " closed=" + session.payloadEvents("CLOSE");
      List<RelayExchange> exchanges = session.sequentialClosingRequests("keeps-open", SEQUENTIAL_REQUESTS);
      session.report("h2-control", exchanges, idle);

      assertThat(exchanges)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED)
          .hasSize(SEQUENTIAL_REQUESTS);
    }
  }

  @Test
  void keptAliveCallersHoldEveryBridgedConnectionOnlyUntilTheyClose(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      List<KeptConnection> kept = new ArrayList<>();
      List<RelayExchange> first = new ArrayList<>();
      List<RelayExchange> second = new ArrayList<>();
      List<RelayExchange> afterClose;
      try {
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS + 1; caller++) {
          KeptConnection connection = session.keptConnection();
          kept.add(connection);
          first.add(connection.request("kept-" + caller + "-first"));
        }
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS; caller++) {
          second.add(kept.get(caller - 1)
              .request("kept-" + caller + "-second"));
        }
      } finally {
        kept.forEach(KeptConnection::close);
      }
      Thread.sleep(PAYLOAD_IDLE_SECONDS * 1000L);
      afterClose = session.sequentialClosingRequests("after-close", BRIDGED_CONNECTIONS);
      List<RelayExchange> all = new ArrayList<>(first);
      all.addAll(second);
      all.addAll(afterClose);
      session.report("h3", all, "");

      assertThat(first.subList(0, BRIDGED_CONNECTIONS))
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
      assertThat(first.getLast()
          .outcome())
          .isEqualTo(RelayOutcome.TIMEOUT);
      assertThat(second)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
      assertThat(afterClose)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
    }
  }

  @Test
  void keptAliveCallerHoldsItsBridgedConnectionOnlyUntilThePayloadClosesItIdle(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, PAYLOAD_IDLE_SECONDS, 0)) {
      session.awaitListening();
      List<KeptConnection> kept = new ArrayList<>();
      List<RelayExchange> first = new ArrayList<>();
      List<RelayExchange> second = new ArrayList<>();
      try {
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS + 1; caller++) {
          KeptConnection connection = session.keptConnection();
          kept.add(connection);
          first.add(connection.request("kept-" + caller + "-first"));
        }
        Thread.sleep(LONGER_THAN_THE_PAYLOAD_IDLE.toMillis());
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS; caller++) {
          second.add(kept.get(caller - 1)
              .request("kept-" + caller + "-second"));
        }
      } finally {
        kept.forEach(KeptConnection::close);
      }
      List<RelayExchange> all = new ArrayList<>(first);
      all.addAll(second);
      session.report("h3-idle-closing", all, "");

      assertThat(first)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
      assertThat(first.getLast()
          .tookMillis())
          .isBetween(1000L, NEXT_KEPT_CALLER_AT_MOST_MILLIS);
      assertThat(second)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.EOF);
    }
  }

  @Test
  void requestRightAfterTheLaunchReturnsIsAnswered(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      RelayExchange immediate = session.closingRequest("immediate", Duration.ZERO, LONG_READ_TIMEOUT);
      session.awaitListening();
      session.report("d", List.of(immediate), "");

      assertThat(immediate.outcome())
          .isEqualTo(RelayOutcome.ANSWERED);
    }
  }

  @Test
  void requestSentLongBeforeThePayloadListensWaitsForItAndIsAnswered(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, PAYLOAD_LISTENS_AFTER_SECONDS)) {
      RelayExchange immediate = session.closingRequest("immediate", Duration.ZERO, LONG_READ_TIMEOUT);
      session.awaitListening();
      List<RelayExchange> after = session.sequentialClosingRequests("after-listening", 2 * BRIDGED_CONNECTIONS);
      List<RelayExchange> all = new ArrayList<>(List.of(immediate));
      all.addAll(after);
      session.report("d-late-payload", all, "");

      assertThat(immediate)
          .matches(exchange -> exchange.outcome() == RelayOutcome.ANSWERED
              && exchange.tookMillis() >= (PAYLOAD_LISTENS_AFTER_SECONDS - 1) * 1000L);
      assertThat(after)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
    }
  }

  @Test
  void callerThatPausesLongerThanThePayloadIdleBeforeItsFirstByteGetsNoByte(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, PAYLOAD_IDLE_SECONDS, 0)) {
      session.awaitListening();
      RelayExchange control = session.closingRequest("no-pause", Duration.ZERO, READ_TIMEOUT);
      RelayExchange paused = session.closingRequest("paused", LONGER_THAN_THE_PAYLOAD_IDLE, READ_TIMEOUT);
      session.report("e", List.of(control, paused), "");

      assertThat(control.outcome())
          .isEqualTo(RelayOutcome.ANSWERED);
      assertThat(paused)
          .matches(exchange -> exchange.outcome() == RelayOutcome.EOF && exchange.bytes() == 0);
    }
  }

  @Test
  void callerReadingToTheEndOfTheStreamGetsTheEndAsSoonAsOneReadingByLengthGetsItsAnswer(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      RelayExchange byLength = session.closingRequest("length", Duration.ZERO, LONG_READ_TIMEOUT);
      RelayExchange toTheEnd = session.closingRequestToTheEndOfTheStream("stream", LONG_READ_TIMEOUT);
      session.report("drain", List.of(byLength, toTheEnd), "");

      assertThat(byLength)
          .matches(exchange -> exchange.outcome() == RelayOutcome.ANSWERED && exchange.tookMillis() < 1000L);
      assertThat(toTheEnd)
          .matches(exchange -> exchange.outcome() == RelayOutcome.EOF && exchange.bytes() == byLength.bytes()
              && exchange.tookMillis() < 1000L);
    }
  }

  @Test
  void anEchoPayloadThatClosesIdleConnectionsAnswersEverySequentialRoundTrip(@TempDir Path temp) throws Exception {
    try (Session session = Session.echo(temp, PAYLOAD_IDLE_SECONDS)) {
      session.awaitMarker(ECHO_LISTENING);
      List<RelayExchange> exchanges = new ArrayList<>();
      for (int attempt = 1; attempt <= ECHO_REQUESTS; attempt++) {
        exchanges.add(session.echoRoundTrip("ping-" + attempt));
      }
      session.report("h4", exchanges, "");

      assertThat(exchanges)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED)
          .hasSize(ECHO_REQUESTS);
    }
  }

  @Test
  void keptAliveCallersAfterTheEarlierOnesClosedAreAnswered(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      List<RelayExchange> earlier = new ArrayList<>();
      List<KeptConnection> held = new ArrayList<>();
      try {
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS; caller++) {
          KeptConnection connection = session.keptConnection();
          held.add(connection);
          earlier.add(connection.request("held-" + caller));
        }
      } finally {
        held.forEach(KeptConnection::close);
      }
      List<RelayExchange> later = new ArrayList<>();
      for (int caller = BRIDGED_CONNECTIONS + 1; caller <= BRIDGED_CONNECTIONS + KEPT_CALLERS_AFTER_CLOSE; caller++) {
        KeptConnection connection = session.keptConnection();
        try {
          later.add(connection.request("later-" + caller + "-first"));
          later.add(connection.request("later-" + caller + "-second"));
        } finally {
          connection.close();
        }
      }
      List<RelayExchange> all = new ArrayList<>(earlier);
      all.addAll(later);
      session.report("kept-after-close", all, "");

      assertThat(earlier)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
      assertThat(later)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED)
          .hasSize(2 * KEPT_CALLERS_AFTER_CLOSE);
    }
  }

  @Test
  void callersReadingToTheEndOfTheStreamGetTheEndAsSoonAsThePayloadCloses(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      List<RelayExchange> readers = new ArrayList<>();
      for (int reader = 1; reader <= READERS_TO_THE_END; reader++) {
        readers.add(session.closingRequestToTheEndOfTheStream("to-the-end-" + reader, LONG_READ_TIMEOUT));
      }
      session.report("eof-latency", readers, "");

      assertThat(readers)
          .allMatch(exchange -> exchange.outcome() == RelayOutcome.EOF && exchange.bytes() > 0 && exchange.tookMillis() < 1000L);
    }
  }

  @Test
  void abandonedCallersLeaveNoRelayThreadBehind(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      List<KeptConnection> held = new ArrayList<>();
      List<RelayExchange> exchanges = new ArrayList<>();
      RelayThreadCount before;
      RelayThreadCount justAfter;
      RelayThreadCount after;
      try {
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS; caller++) {
          KeptConnection connection = session.keptConnection();
          held.add(connection);
          exchanges.add(connection.request("held-" + caller));
        }
        Thread.sleep(POLL_INTERVAL.toMillis());
        before = RelayThreadCount.now();
        List<Socket> abandoned = new ArrayList<>();
        for (int caller = 1; caller <= ABANDONED_CALLERS; caller++) {
          Socket socket = session.connect(READ_TIMEOUT);
          abandoned.add(socket);
          socket.getOutputStream()
              .write(httpRequest("abandoned-" + caller, false));
        }
        Thread.sleep(ABANDONED_AFTER.toMillis());
        for (Socket socket : abandoned) {
          socket.close();
        }
        Thread.sleep(POLL_INTERVAL.toMillis());
        justAfter = RelayThreadCount.now();
        Thread.sleep(PAST_THE_PAIRING_WAIT.toMillis());
        after = RelayThreadCount.now();
      } finally {
        held.forEach(KeptConnection::close);
      }
      List<RelayExchange> control = session.sequentialClosingRequests("after-abandoned", BRIDGED_CONNECTIONS);
      exchanges.addAll(control);
      session.report("abandoned", exchanges, "relay threads before=" + before.relay() + " justAfter=" + justAfter.relay() + " after="
          + after.relay() + " jvm threads before=" + before.jvm() + " justAfter=" + justAfter.jvm() + " after=" + after.jvm());

      assertThat(justAfter.relay())
          .isEqualTo(before.relay() + ABANDONED_CALLERS);
      assertThat(after.relay())
          .isEqualTo(before.relay());
      assertThat(control)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
    }
  }

  @Test
  void shortSequentialRequestsAgainstaPayloadThatClosesIdleConnectionsAreAllAnswered(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, PAYLOAD_IDLE_SECONDS, 0)) {
      session.awaitListening();
      List<RelayExchange> exchanges = new ArrayList<>();
      for (int attempt = 1; attempt <= SHORT_REQUESTS; attempt++) {
        exchanges.add(session.closingRequest("short-" + attempt, Duration.ZERO, READ_TIMEOUT));
        Thread.sleep(SHORT_REQUEST_GAP.toMillis());
      }
      session.report("short-50", exchanges, "");

      assertThat(exchanges)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED)
          .hasSize(SHORT_REQUESTS);
    }
  }

  @Test
  void callerThatHalfClosesAfterItsRequestGetsAnAnswerThatComesLaterThanSocatsDefaultLinger(@TempDir Path temp)
      throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      RelayExchange control = session.closingRequest(SLOW_PATH + "-whole", Duration.ZERO, LONG_READ_TIMEOUT);
      RelayExchange halfClosed = session.halfClosingRequest(SLOW_PATH + "-half", LONG_READ_TIMEOUT);
      session.report("half-close", List.of(control, halfClosed), "");

      assertThat(List.of(control, halfClosed))
          .allMatch(exchange -> exchange.outcome() == RelayOutcome.ANSWERED
              && exchange.tookMillis() >= (long) (SLOW_ANSWER_SECONDS * 1000) - 100L);
    }
  }

  @Test
  void whatTheCallerSendsShortlyAfterThePayloadEndedItsSideReachesThePayload(@TempDir Path temp) throws Exception {
    assertThat(bytesReachingThePayloadAfterItsEnd(temp, INSIDE_THE_OPEN_WINDOW))
        .isEqualTo(SENT_AFTER_THE_PAYLOADS_END.length());
  }

  @Test
  void whatTheCallerSendsOneSecondAfterThePayloadEndedItsSideNeverReachesThePayload(@TempDir Path temp) throws Exception {
    assertThat(bytesReachingThePayloadAfterItsEnd(temp, PAST_THE_OPEN_WINDOW))
        .isZero();
  }

  @Test
  void whatTheCallerKeepsSendingAfterThePayloadEndedItsSideReachesThePayloadWhole(@TempDir Path temp) throws Exception {
    try (Session session = Session.python(temp, "half-closer.py", HALF_CLOSER)) {
      session.awaitMarker(HALF_CLOSER_LISTENING);
      int sent = session.keepSendingAfterThePayloadsAnswer();
      int reached = session.awaitBytesAfterTheHalfClose();
      session.report("trickle", List.of(), "sent " + sent + " reached " + reached);

      assertThat(sent)
          .isEqualTo(TRICKLED_BYTES);
      assertThat(reached)
          .isEqualTo(TRICKLED_BYTES);
    }
  }

  private static int bytesReachingThePayloadAfterItsEnd(Path temp, Duration pause) throws Exception {
    try (Session session = Session.python(temp, "half-closer.py", HALF_CLOSER)) {
      session.awaitMarker(HALF_CLOSER_LISTENING);
      RelayExchange exchange = session.sendAfterThePayloadsEnd("hello", pause);
      int reached = session.awaitBytesAfterTheHalfClose();
      session.report("payload-half-close-" + pause.toMillis(), List.of(exchange), "reached the payload after its half-close bytes="
          + reached);

      assertThat(exchange.outcome())
          .isEqualTo(RelayOutcome.EOF);
      return reached;
    }
  }

  @Test
  void callersThatGaveUpKeepTheirBridgedConnectionsUntilTheSilentPayloadAnswers(@TempDir Path temp) throws Exception {
    try (Session session = Session.http(temp, NEVER, 0)) {
      session.awaitListening();
      List<KeptConnection> gaveUp = new ArrayList<>();
      for (int caller = 1; caller <= BRIDGED_CONNECTIONS; caller++) {
        KeptConnection connection = session.keptConnection();
        gaveUp.add(connection);
        connection.send(SLOW_PATH + "-given-up-" + caller);
      }
      Thread.sleep(GAVE_UP_AFTER.toMillis());
      gaveUp.forEach(KeptConnection::close);
      RelayExchange next = session.closingRequest("after-given-up", Duration.ZERO, LONG_READ_TIMEOUT);
      session.report("given-up", List.of(next), "");

      assertThat(next.outcome())
          .isEqualTo(RelayOutcome.ANSWERED);
      assertThat(next.tookMillis())
          .isGreaterThan(LONGER_THAN_A_FREE_CONNECTION_TAKES_MILLIS);
    }
  }

  @Test
  void sessionsClosedWhileTheirCallersDoNotReadLeaveNoRelayThreadOrDescriptorBehind(@TempDir Path temp) throws Exception {
    List<Socket> callers = new ArrayList<>();
    try {
      long threads = RelayThreadCount.now()
          .relay();
      callers.add(callerThatDoesNotRead(Files.createDirectory(temp.resolve("first"))));
      long descriptors = settled(RelayThreadCount::openDescriptors, Long.MIN_VALUE);
      long most = 0;
      for (int session = 1; session <= SESSIONS_LEFT_BEHIND; session++) {
        callers.add(callerThatDoesNotRead(Files.createDirectory(temp.resolve("session-" + session))));
        most = Math.max(most, settled(RelayThreadCount::openDescriptors, descriptors + session) - session);
      }
      long threadsAfter = settled(() -> RelayThreadCount.now()
          .relay(), threads);
      System.out.println("OBSERVED left-behind relay threads before=" + threads + " after=" + threadsAfter + " descriptors after one="
          + descriptors + " most later without the callers=" + most);

      assertThat(threadsAfter)
          .isEqualTo(threads);
      assertThat(most)
          .isLessThanOrEqualTo(descriptors);
      assertThat(callers)
          .noneMatch(Socket::isClosed);
    } finally {
      for (Socket caller : callers) {
        caller.close();
      }
    }
  }

  @Test
  void lastAnswerOfaPayloadThatExitedReachesaSlowCallerWholeWhenTheHostClosesAtOnce(@TempDir Path temp) throws Exception {
    List<Socket> callers = new ArrayList<>();
    try (Session session = Session.python(temp, "socket-client.py", SOCKET_CLIENT, "answer-and-exit")) {
      session.awaitMarker(SOCKET_CLIENT_CONNECTED);
      for (int caller = 1; caller <= BRIDGED_CONNECTIONS + 1; caller++) {
        callers.add(session.connect(LONG_READ_TIMEOUT));
        Thread.sleep(POLL_INTERVAL.toMillis());
      }
      callers.getFirst()
          .close();

      assertAnswerArrivesWholeAfterTheClose(session, callers.getLast(), "last-answer-direct");
    } finally {
      for (Socket caller : callers) {
        caller.close();
      }
    }
  }

  @Test
  void lastAnswerThroughTheBridgeReachesaSlowCallerWholeWhenTheHostClosesAtOnce(@TempDir Path temp) throws Exception {
    try (Session session = Session.python(temp, "answerer.py", ANSWERER)) {
      session.awaitMarker(ANSWERER_LISTENING);
      try (Socket caller = session.connect(LONG_READ_TIMEOUT)) {
        assertAnswerArrivesWholeAfterTheClose(session, caller, "last-answer-bridged");
      }
    }
  }

  private static void assertAnswerArrivesWholeAfterTheClose(Session session, Socket caller, String row) throws Exception {
    caller.getOutputStream()
        .write('x');
    session.awaitMarker(WROTE);
    long begun = System.nanoTime();
    session.close();
    long closed = Duration.ofNanos(System.nanoTime() - begun)
        .toMillis();
    Thread.sleep(SLOW_CALLER_STARTS_AFTER.toMillis());
    long received = caller.getInputStream()
        .transferTo(OutputStream.nullOutputStream());
    long written = session.bytesWritten();
    session.report(row, List.of(), "wrote " + written + " received " + received + " close took " + closed + "ms");

    assertThat(received)
        .isPositive()
        .isEqualTo(written);
  }

  private static Socket callerThatDoesNotRead(Path temp) throws Exception {
    try (Session session = Session.python(temp, "flooder.py", FLOODER)) {
      session.awaitMarker(FLOODER_LISTENING);
      Socket caller = session.connect(READ_TIMEOUT);
      caller.getOutputStream()
          .write('x');
      session.awaitMarker(BLOCKED);
      return caller;
    }
  }

  private static long settled(LongSupplier count, long expected) throws InterruptedException {
    long deadline = System.nanoTime() + RELEASED.toNanos();
    while (count.getAsLong() > expected && System.nanoTime() < deadline) {
      Thread.sleep(POLL_INTERVAL.toMillis());
    }
    return count.getAsLong();
  }

  @Test
  void payloadReachesTheControlSocketDirectly(@TempDir Path temp) throws Exception {
    try (Session session = Session.python(temp, "socket-client.py", SOCKET_CLIENT, "greet")) {
      session.awaitMarker(SOCKET_CLIENT_CONNECTED);

      assertThat(readByTheCallerPastTheBridgedConnections(session))
          .isEqualTo(ascii(GREETING_FROM_THE_SOCKET));
    }
  }

  private static byte[] readByTheCallerPastTheBridgedConnections(Session session) throws Exception {
    List<Socket> callers = new ArrayList<>();
    try {
      for (int caller = 1; caller <= BRIDGED_CONNECTIONS + 1; caller++) {
        callers.add(session.connect(NEXT_CALLER_WAITS));
        Thread.sleep(POLL_INTERVAL.toMillis());
      }
      Socket past = callers.getLast();
      assertThatThrownBy(() -> past.getInputStream()
          .read())
          .isInstanceOf(SocketTimeoutException.class);
      callers.getFirst()
          .close();
      past.setSoTimeout((int) READ_TIMEOUT.toMillis());
      return past.getInputStream()
          .readNBytes(GREETING_FROM_THE_SOCKET.length());
    } finally {
      for (Socket caller : callers) {
        caller.close();
      }
    }
  }

  @Test
  void sessionWithAnExceptionInThePrivateTmpAnswersItsCallersAndKeepsTheDirectoryAboveTheExceptionLocked(@TempDir Path temp)
      throws Exception {
    Path root = temp.toRealPath();
    Path workspace = Files.createDirectory(root.resolve("workspace"));
    Path ready = workspace.resolve("ready");
    Path scratch = Path.of("/tmp", root.getFileName() + "-scratch");
    Path held = scratch.resolve("held");
    Path neighbour = scratch.resolve("neighbour");
    List<String> command = new ArrayList<>(List.of("/bin/sh", "-c", "python3 -I \"$1\" " + SANDBOX_CONTROL_PLANE_PORT + " " + NEVER
        + " 0 & client=$2; shift 2; \"$@\"; exec python3 -I \"$client\" " + SANDBOX_CONTROL_PLANE_PORT + " " + BESIDE_A_SERVER, "joined",
        Files.writeString(workspace.resolve("server.py"), SERVER)
            .toString(),
        Files.writeString(workspace.resolve("socket-client.py"), SOCKET_CLIENT)
            .toString()));
    command.addAll(DirectCalls.commandFor(List.of(
        new DirectCall("callers answered", DirectOperation.WAIT_READ, ready, ready),
        DirectCall.write("fixture written", held.resolve(".env")),
        DirectCall.read("fixture read", held.resolve(".env")),
        DirectCall.mkdir("neighbour made", neighbour),
        new DirectCall("neighbour renamed", DirectOperation.RENAME, neighbour, scratch.resolve("neighbour-aside")),
        new DirectCall("held renamed", DirectOperation.RENAME, held, scratch.resolve("held-aside"))
    )));
    try (Session session = Session.launch(root, workspace, command, List.of(
        FilesystemRule.allow(RulePath.tree(workspace), "workspace", AccessKind.READ),
        FilesystemRule.allowReadWrite(RulePath.tree(scratch), "scratch"),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files"),
        FilesystemRule.exception(RulePath.literal(held.resolve(".env")), "fixture", AccessKind.READ)
    ))) {
      session.awaitListening();
      final List<RelayExchange> exchanges = session.sequentialClosingRequests("beside-an-exception", SEQUENTIAL_REQUESTS);
      Thread.sleep(BRIDGE_SETTLED.toMillis());
      Files.writeString(ready, "ready");
      session.awaitMarker(SOCKET_CLIENT_CONNECTED);
      final byte[] greeting = readByTheCallerPastTheBridgedConnections(session);
      List<DirectCallOutcome> outcomes = DirectCalls.outcomesIn(Files.readString(session.logFile));
      session.report("joined", exchanges, "calls " + outcomes);

      assertThat(exchanges)
          .hasSize(SEQUENTIAL_REQUESTS)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
      assertThat(greeting)
          .isEqualTo(ascii(GREETING_FROM_THE_SOCKET));
      assertThat(outcomes.subList(0, 5))
          .allMatch(DirectCallOutcome::succeeded);
      assertThat(outcomes.get(2)
          .bytes())
          .isEqualTo("CONTROL");
      ProfileRefusals.refused(outcomes.getLast());
      assertThat(outcomes)
          .hasSize(6);
    }
  }

  @Test
  void payloadThatOpensAndClosesTheControlSocketWithoutEndHoldsTheRelayNoLongerThanTheCaller(@TempDir Path temp) throws Exception {
    try (Session session = Session.python(temp, "socket-client.py", SOCKET_CLIENT, "churn")) {
      session.awaitMarker(SOCKET_CLIENT_CONNECTED);
      List<Socket> holding = new ArrayList<>();
      RelayExchange last;
      Thread.State idle;
      List<String> lines;
      RelayExchange afterOneLeft;
      List<String> linesAfterOneLeft;
      try {
        for (int caller = 1; caller <= BRIDGED_CONNECTIONS; caller++) {
          holding.add(session.connect(READ_TIMEOUT));
          Thread.sleep(POLL_INTERVAL.toMillis());
        }
        assertThat(session.exchangeLines())
            .isEmpty();
        last = session.endOfTheStream("past-the-held", PAST_THE_PAIRING_WAIT.plus(READ_TIMEOUT));
        Thread.sleep(BRIDGE_SETTLED.toMillis());
        lines = session.exchangeLines();
        idle = pairingThreadState();
        holding.getFirst()
            .close();
        afterOneLeft = session.closingRequest("after-one-left", Duration.ZERO, PAST_THE_PAIRING_WAIT.plus(READ_TIMEOUT));
        Thread.sleep(BRIDGE_SETTLED.toMillis());
        linesAfterOneLeft = session.exchangeLines();
      } finally {
        for (Socket caller : holding) {
          caller.close();
        }
      }
      session.report("socket-churn", List.of(last, afterOneLeft), "pairing thread " + idle + " lines " + linesAfterOneLeft);

      assertThat(last.outcome())
          .isEqualTo(RelayOutcome.EOF);
      assertThat(last.tookMillis())
          .isLessThan(PAST_THE_PAIRING_WAIT.toMillis());
      assertThat(lines)
          .containsExactly("control-plane relay closed a caller no bridged connection took within "
              + SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT);
      assertThat(idle)
          .isEqualTo(Thread.State.WAITING);
      assertThat(afterOneLeft)
          .matches(exchange -> exchange.outcome() == RelayOutcome.EOF
              && exchange.tookMillis() < SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT.toMillis());
      assertThat(linesAfterOneLeft)
          .hasSize(2)
          .last()
          .asString()
          .containsPattern("discarded at end of stream: at least ([2-9]|[1-9][0-9]+)$");
    }
  }

  @Test
  void callersThatGaveUpOnSilentConnectionsOfThePayloadHoldNoMoreThanTheReservedShareUntilItLetsGo(@TempDir Path temp)
      throws Exception {
    try (Session session = Session.python(temp, "socket-client.py", SOCKET_CLIENT, SandboxTimeouts.defaults()
        .withControlPlanePairingWait(SHORT_PAIRING_WAIT), "hold-silent")) {
      session.awaitMarker(SOCKET_CLIENT_CONNECTED);
      ProxyFixedShare without = ProxyFixedShare.onLinux(0);
      ProxyFixedShare with = ProxyFixedShare.onLinux(BRIDGED_CONNECTIONS);
      final long threads = RelayThreadCount.now()
          .relay();
      final long descriptors = RelayThreadCount.openDescriptors();
      for (int poll = 1; poll <= POLLS_THAT_GIVE_UP; poll++) {
        try (Socket caller = session.connect(READ_TIMEOUT)) {
          caller.getOutputStream()
              .write('x');
          Thread.sleep(POLL_INTERVAL.toMillis());
        }
      }
      Thread.sleep(SHORT_PAIRING_WAIT.plus(POLL_INTERVAL)
          .toMillis());
      final long threadsHeld = settled(() -> RelayThreadCount.now()
          .relay(), threads + BRIDGED_CONNECTIONS) - threads;
      final long descriptorsHeld = settled(RelayThreadCount::openDescriptors,
          descriptors + with.descriptors() - without.descriptors()) - descriptors;
      Files.writeString(session.logFile.resolveSibling("workspace")
          .resolve(LET_GO), "go");
      session.awaitMarker(LETS_GO);
      List<RelayExchange> after = new ArrayList<>();
      for (int caller = 1; caller <= 2 * BRIDGED_CONNECTIONS; caller++) {
        after.add(session.closingRequestToTheEndOfTheStream("after-" + caller, READ_TIMEOUT));
      }
      session.report("silent", after, "held threads=" + threadsHeld + " descriptors=" + descriptorsHeld);

      assertThat(threadsHeld)
          .isEqualTo(BRIDGED_CONNECTIONS)
          .isLessThanOrEqualTo(with.threads() - without.threads());
      assertThat(descriptorsHeld)
          .isLessThanOrEqualTo(with.descriptors() - without.descriptors());
      assertThat(after)
          .allMatch(exchange -> exchange.outcome() == RelayOutcome.EOF && exchange.bytes() == FAREWELL.length());
    }
  }

  private static Thread.State pairingThreadState() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(thread -> thread.getName()
            .equals(PAIRING_THREAD))
        .findFirst()
        .orElseThrow()
        .getState();
  }

  @Test
  void payloadThatSpeaksFirstGreetsEveryCallerThatWaitsForTheGreeting(@TempDir Path temp) throws Exception {
    try (Session session = Session.python(temp, "greeter.py", GREETER)) {
      session.awaitMarker(GREETER_LISTENING);
      List<RelayExchange> exchanges = new ArrayList<>();
      for (int caller = 1; caller <= BRIDGED_CONNECTIONS + 1; caller++) {
        exchanges.add(session.greetedRoundTrip("ping-" + caller));
      }
      session.report("greeting", exchanges, "");

      assertThat(exchanges)
          .extracting(RelayExchange::outcome)
          .containsOnly(RelayOutcome.ANSWERED);
    }
  }

  @Test
  void callersOfaPayloadThatClosesEveryConnectionAtOnceGetTheEndWithNoByteBeforeThePairingWait(@TempDir Path temp) throws Exception {
    try (Session session = Session.python(temp, "closer.py", CLOSER)) {
      session.awaitMarker(CLOSER_LISTENING);
      Thread.sleep(BRIDGE_SETTLED.toMillis());
      RelayExchange waiting = session.endOfTheStream("waits-for-a-byte", PAST_THE_PAIRING_WAIT.plus(READ_TIMEOUT));
      RelayExchange sending = session.closingRequest("sends-first", Duration.ZERO, PAST_THE_PAIRING_WAIT.plus(READ_TIMEOUT));
      session.report("closer", List.of(waiting, sending), "closed by the payload " + session.logLines(CLOSED));

      assertThat(List.of(waiting, sending))
          .allMatch(exchange -> exchange.outcome() == RelayOutcome.EOF && exchange.bytes() == 0)
          .allMatch(exchange -> exchange.tookMillis() < SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT.toMillis());
    }
  }

  private static final class Session implements AutoCloseable {

    private final SandboxedProcess process;
    private final URI controlPlane;
    private final Path logFile;
    private final List<String> diagnostics;
    private final long origin;

    private Session(SandboxedProcess process, Path logFile, List<String> diagnostics) {
      this.process = process;
      this.controlPlane = process.controlPlaneUri()
          .orElseThrow();
      this.logFile = logFile;
      this.diagnostics = diagnostics;
      this.origin = System.nanoTime();
    }

    static Session http(Path temp, int idleSeconds, int delaySeconds) throws IOException {
      return http(temp, idleSeconds, delaySeconds, SandboxLimits.defaults());
    }

    static Session http(Path temp, int idleSeconds, int delaySeconds, SandboxLimits limits) throws IOException {
      Path root = temp.toRealPath();
      Path workspace = Files.createDirectory(root.resolve("workspace"));
      Path server = Files.writeString(workspace.resolve("server.py"), SERVER);
      return launch(root, workspace, List.of("/bin/sh", "-c", "exec python3 -I " + shellQuoted(server) + " "
          + SANDBOX_CONTROL_PLANE_PORT + " " + idleSeconds + " " + delaySeconds), readingTheWorkspace(workspace), limits,
          SandboxTimeouts.defaults());
    }

    static Session python(Path temp, String name, String program, String... arguments) throws IOException {
      return python(temp, name, program, SandboxTimeouts.defaults(), arguments);
    }

    static Session python(Path temp, String name, String program, SandboxTimeouts timeouts, String... arguments) throws IOException {
      Path root = temp.toRealPath();
      Path workspace = Files.createDirectory(root.resolve("workspace"));
      Path server = Files.writeString(workspace.resolve(name), program);
      return launch(root, workspace, List.of("/bin/sh", "-c", "exec python3 -I " + shellQuoted(server) + " "
          + SANDBOX_CONTROL_PLANE_PORT + " " + String.join(" ", arguments)), readingTheWorkspace(workspace),
          SandboxLimits.defaults(), timeouts);
    }

    static Session echo(Path temp, int idleSeconds) throws IOException {
      Path root = temp.toRealPath();
      Path workspace = Files.createDirectory(root.resolve("workspace"));
      return launch(root, workspace, "socat -T " + idleSeconds + " TCP-LISTEN:" + SANDBOX_CONTROL_PLANE_PORT
          + ",bind=127.0.0.1,reuseaddr,fork EXEC:/bin/cat & echo " + ECHO_LISTENING + "; sleep 300");
    }

    private static Session launch(Path root, Path workspace, String payload) throws IOException {
      return launch(root, workspace, List.of("/bin/sh", "-c", payload), readingTheWorkspace(workspace));
    }

    private static Session launch(Path root, Path workspace, List<String> command, List<FilesystemRule> rules) throws IOException {
      return launch(root, workspace, command, rules, SandboxLimits.defaults(), SandboxTimeouts.defaults());
    }

    private static Session launch(Path root, Path workspace, List<String> command, List<FilesystemRule> rules, SandboxLimits limits,
        SandboxTimeouts timeouts) throws IOException {
      Path logFile = Files.createFile(root.resolve("launch.log"));
      List<String> diagnostics = new CopyOnWriteArrayList<>();
      SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command(command)
          .sandboxRoot(workspace)
          .logFile(logFile.toFile())
          .limits(limits)
          .timeouts(timeouts)
          .controlPlaneHint(CONTROL_PLANE_HINT);
      rules.forEach(request::filesystemRule);
      return new Session(new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
          .launch(request.build()), logFile, diagnostics);
    }

    private static List<FilesystemRule> readingTheWorkspace(Path workspace) {
      return List.of(FilesystemRule.allow(RulePath.tree(workspace), "workspace", AccessKind.READ));
    }

    void awaitListening() throws IOException {
      awaitMarker(LISTENING);
    }

    void awaitMarker(String marker) throws IOException {
      PayloadLogs.awaitMarker(logFile, marker, READY_TIMEOUT, OsSandboxedProcessLauncherLinuxControlPlaneRelayTest::pause);
    }

    int payloadEvents(String kind) throws IOException {
      return (int) Files.readAllLines(logFile)
          .stream()
          .filter(line -> line.matches("PAYLOAD [0-9.]+ " + kind + "( .*)?"))
          .count();
    }

    void awaitPayloadEvents(String kind, int count) throws Exception {
      long deadline = System.nanoTime() + READY_TIMEOUT.toNanos();
      while (payloadEvents(kind) < count && System.nanoTime() < deadline) {
        Thread.sleep(POLL_INTERVAL.toMillis());
      }
      if (payloadEvents(kind) != count) {
        report("awaited " + count + " " + kind, List.of(), "");
      }
      assertThat(payloadEvents(kind))
          .isEqualTo(count);
    }

    long millisSinceLaunch() {
      return Duration.ofNanos(System.nanoTime() - origin)
          .toMillis();
    }

    RelayExchange closingRequest(String label, Duration pauseBeforeSending, Duration readTimeout) {
      long started = millisSinceLaunch();
      try (Socket socket = connect(readTimeout)) {
        if (!pauseBeforeSending.isZero()) {
          Thread.sleep(pauseBeforeSending.toMillis());
        }
        socket.getOutputStream()
            .write(httpRequest(label, false));
        return readResponse(socket.getInputStream(), label, started);
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
        throw new IllegalStateException(interrupted);
      } catch (IOException failure) {
        return failed(label, failure, 0, started);
      }
    }

    RelayExchange closingRequestToTheEndOfTheStream(String label, Duration readTimeout) {
      long started = millisSinceLaunch();
      try (Socket socket = connect(readTimeout)) {
        socket.getOutputStream()
            .write(httpRequest(label, false));
        InputStream in = socket.getInputStream();
        int bytes = 0;
        byte[] buffer = new byte[4096];
        try {
          for (int read = in.read(buffer); read >= 0; read = in.read(buffer)) {
            bytes += read;
          }
        } catch (IOException failure) {
          return failed(label, failure, bytes, started);
        }
        return exchange(label, RelayOutcome.EOF, bytes, started);
      } catch (IOException failure) {
        return failed(label, failure, 0, started);
      }
    }

    RelayExchange halfClosingRequest(String label, Duration readTimeout) {
      long started = millisSinceLaunch();
      try (Socket socket = connect(readTimeout)) {
        socket.getOutputStream()
            .write(httpRequest(label, false));
        socket.shutdownOutput();
        return readResponse(socket.getInputStream(), label, started);
      } catch (IOException failure) {
        return failed(label, failure, 0, started);
      }
    }

    RelayExchange sendAfterThePayloadsEnd(String line, Duration pause) throws InterruptedException {
      long started = millisSinceLaunch();
      try (Socket socket = connect(LONG_READ_TIMEOUT)) {
        socket.getOutputStream()
            .write(ascii(line + "\n"));
        RelayExchange ended = exchange(line, RelayOutcome.EOF, socket.getInputStream()
            .readAllBytes().length, started);
        Thread.sleep(pause.toMillis());
        sendLast(socket);
        return ended;
      } catch (IOException failure) {
        return failed(line, failure, 0, started);
      }
    }

    int keepSendingAfterThePayloadsAnswer() throws Exception {
      try (Socket socket = connect(LONG_READ_TIMEOUT)) {
        socket.getOutputStream()
            .write(ascii("hello\n"));
        assertThat(socket.getInputStream()
            .readNBytes(HALF_CLOSERS_ANSWER.length()))
            .isEqualTo(ascii(HALF_CLOSERS_ANSWER));
        int sent = 0;
        try {
          while (sent < TRICKLED_BYTES) {
            Thread.sleep(TRICKLE_GAP.toMillis());
            socket.getOutputStream()
                .write('t');
            sent++;
          }
          socket.shutdownOutput();
        } catch (IOException refused) {
          NoOp.ignore(refused);
        }
        return sent;
      }
    }

    private static void sendLast(Socket socket) {
      try {
        socket.getOutputStream()
            .write(ascii(SENT_AFTER_THE_PAYLOADS_END));
        socket.shutdownOutput();
      } catch (IOException refused) {
        NoOp.ignore(refused);
      }
    }

    long bytesWritten() throws IOException {
      Matcher wrote = WROTE_BYTES.matcher(Files.readString(logFile));
      assertThat(wrote.find())
          .isTrue();
      return Long.parseLong(wrote.group(1));
    }

    List<String> exchangeLines() {
      return diagnostics.stream()
          .filter(line -> line.startsWith("control-plane relay"))
          .filter(line -> !line.startsWith("control-plane relay started"))
          .toList();
    }

    RelayExchange greetedRoundTrip(String line) {
      long started = millisSinceLaunch();
      try (Socket socket = connect(READ_TIMEOUT)) {
        InputStream in = socket.getInputStream();
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        try {
          while (!received.toString(StandardCharsets.US_ASCII)
              .endsWith("\n")) {
            int next = in.read();
            if (next < 0) {
              return exchange(line, RelayOutcome.EOF, received.size(), started);
            }
            received.write(next);
          }
          socket.getOutputStream()
              .write(ascii(line + "\n"));
          received.write(in.readAllBytes());
        } catch (IOException failure) {
          return failed(line, failure, received.size(), started);
        }
        RelayOutcome outcome = received.toString(StandardCharsets.US_ASCII)
            .equals(GREETING + "pong " + line + "\n") ? RelayOutcome.ANSWERED : RelayOutcome.EOF;
        return exchange(line, outcome, received.size(), started);
      } catch (IOException failure) {
        return failed(line, failure, 0, started);
      }
    }

    RelayExchange endOfTheStream(String label, Duration readTimeout) {
      long started = millisSinceLaunch();
      try (Socket socket = connect(readTimeout)) {
        byte[] received;
        try {
          received = socket.getInputStream()
              .readAllBytes();
        } catch (IOException failure) {
          return failed(label, failure, 0, started);
        }
        return exchange(label, RelayOutcome.EOF, received.length, started);
      } catch (IOException failure) {
        return failed(label, failure, 0, started);
      }
    }

    long logLines(String line) throws IOException {
      return Files.readAllLines(logFile)
          .stream()
          .filter(line::equals)
          .count();
    }

    int awaitBytesAfterTheHalfClose() throws IOException {
      awaitMarker(AFTER_HALF_CLOSE);
      Matcher reached = AFTER_HALF_CLOSE_BYTES.matcher(Files.readString(logFile));
      assertThat(reached.find())
          .isTrue();
      return Integer.parseInt(reached.group(1));
    }

    List<RelayExchange> sequentialClosingRequests(String label, int count) {
      List<RelayExchange> exchanges = new ArrayList<>();
      for (int attempt = 1; attempt <= count; attempt++) {
        exchanges.add(closingRequest(label + "-" + attempt, Duration.ZERO, READ_TIMEOUT));
      }
      return exchanges;
    }

    KeptConnection keptConnection() throws IOException {
      return new KeptConnection(this, connect(READ_TIMEOUT));
    }

    RelayExchange echoRoundTrip(String line) {
      long started = millisSinceLaunch();
      try (Socket socket = connect(READ_TIMEOUT)) {
        socket.getOutputStream()
            .write(ascii(line + "\n"));
        InputStream in = socket.getInputStream();
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        try {
          while (!received.toString(StandardCharsets.UTF_8)
              .contains("\n")) {
            int next = in.read();
            if (next < 0) {
              return exchange(line, RelayOutcome.EOF, received.size(), started);
            }
            received.write(next);
          }
        } catch (IOException failure) {
          return failed(line, failure, received.size(), started);
        }
        RelayOutcome outcome = received.toString(StandardCharsets.UTF_8)
            .equals(line + "\n") ? RelayOutcome.ANSWERED : RelayOutcome.EOF;
        return exchange(line, outcome, received.size(), started);
      } catch (IOException failure) {
        return failed(line, failure, 0, started);
      }
    }

    Socket connect(Duration readTimeout) throws IOException {
      Socket socket = new Socket();
      try {
        socket.connect(new InetSocketAddress(controlPlane.getHost(), controlPlane.getPort()), (int) READ_TIMEOUT.toMillis());
        socket.setSoTimeout((int) readTimeout.toMillis());
        return socket;
      } catch (IOException | RuntimeException failure) {
        socket.close();
        throw failure;
      }
    }

    RelayExchange readResponse(InputStream in, String label, long started) {
      ByteArrayOutputStream received = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      try {
        while (!completeResponse(received.toByteArray())) {
          int read = in.read(buffer);
          if (read < 0) {
            return exchange(label, RelayOutcome.EOF, received.size(), started);
          }
          received.write(buffer, 0, read);
        }
        return exchange(label, RelayOutcome.ANSWERED, received.size(), started);
      } catch (IOException failure) {
        return failed(label, failure, received.size(), started);
      }
    }

    private RelayExchange failed(String label, IOException failure, int bytes, long started) {
      RelayOutcome outcome = switch (failure) {
        case SocketTimeoutException _ -> RelayOutcome.TIMEOUT;
        case ConnectException _ -> RelayOutcome.REFUSED;
        case SocketException _ -> RelayOutcome.RESET;
        default -> RelayOutcome.RESET;
      };
      return exchange(label, outcome, bytes, started);
    }

    private RelayExchange exchange(String label, RelayOutcome outcome, int bytes, long started) {
      return new RelayExchange(label, outcome, bytes, started, millisSinceLaunch() - started);
    }

    void report(String test, List<RelayExchange> exchanges, String note) throws IOException {
      StringBuilder observed = new StringBuilder();
      observed.append("OBSERVED ")
          .append(test)
          .append(' ')
          .append(note)
          .append('\n');
      exchanges.forEach(exchange -> observed.append("OBSERVED ")
          .append(test)
          .append(' ')
          .append(exchange.row())
          .append('\n'));
      Files.readAllLines(logFile)
          .forEach(line -> observed.append("OBSERVED ")
              .append(test)
              .append(" log ")
              .append(line)
              .append('\n'));
      diagnostics.stream()
          .filter(line -> line.contains("control-plane"))
          .forEach(line -> observed.append("OBSERVED ")
              .append(test)
              .append(" diagnostics ")
              .append(line)
              .append('\n'));
      System.out.print(observed);
    }

    @Override
    public void close() {
      process.close();
    }
  }

  private static final class KeptConnection implements AutoCloseable {

    private final Session session;
    private final Socket socket;

    private KeptConnection(Session session, Socket socket) {
      this.session = session;
      this.socket = socket;
    }

    void send(String label) throws IOException {
      socket.getOutputStream()
          .write(httpRequest(label, true));
    }

    RelayExchange answer(String label, long started) {
      try {
        return session.readResponse(socket.getInputStream(), label, started);
      } catch (IOException failure) {
        return session.failed(label, failure, 0, started);
      }
    }

    boolean getsNoByteFor(Duration wait) throws IOException {
      int usual = socket.getSoTimeout();
      socket.setSoTimeout((int) wait.toMillis());
      try {
        socket.getInputStream()
            .read();
        return false;
      } catch (SocketTimeoutException _) {
        return true;
      } finally {
        socket.setSoTimeout(usual);
      }
    }

    RelayExchange request(String label) {
      long started = session.millisSinceLaunch();
      try {
        socket.getOutputStream()
            .write(httpRequest(label, true));
        return session.readResponse(socket.getInputStream(), label, started);
      } catch (IOException failure) {
        return session.failed(label, failure, 0, started);
      }
    }

    @Override
    public void close() {
      try {
        socket.close();
      } catch (IOException failure) {
        throw new IllegalStateException(failure);
      }
    }
  }

  private static byte[] httpRequest(String label, boolean keepAlive) {
    return ascii("GET /" + label + " HTTP/1.1\r\nHost: control-plane\r\nConnection: " + (keepAlive ? "keep-alive" : "close")
        + "\r\n\r\n");
  }

  private static byte[] ascii(String text) {
    return text.getBytes(StandardCharsets.US_ASCII);
  }

  private static boolean completeResponse(byte[] received) {
    String text = new String(received, StandardCharsets.ISO_8859_1);
    int headersEnd = text.indexOf("\r\n\r\n");
    if (headersEnd < 0) {
      return false;
    }
    Matcher length = CONTENT_LENGTH.matcher(text.substring(0, headersEnd)
        .toLowerCase(Locale.ROOT));
    return length.find() && received.length >= headersEnd + 4 + Integer.parseInt(length.group(1));
  }

  private static String shellQuoted(Path path) {
    return "'" + path.toString()
        .replace("'", "'\\''") + "'";
  }

  private static void pause() {
    try {
      Thread.sleep(POLL_INTERVAL.toMillis());
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }
}
