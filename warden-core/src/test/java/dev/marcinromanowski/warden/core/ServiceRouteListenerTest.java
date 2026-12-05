package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class ServiceRouteListenerTest {

  private static final String REPLY = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

  private final List<Socket> opened = new ArrayList<>();
  private final ScheduledExecutorService client = Executors.newScheduledThreadPool(32);

  @AfterEach
  void closeWhatTheCaseOpened() throws IOException {
    client.shutdownNow();
    synchronized (opened) {
      for (Socket socket : opened) {
        socket.close();
      }
    }
  }

  @ParameterizedTest(name = "request {0} ms before the window ends")
  @ValueSource(longs = {3000, 1000, 500})
  void recordsKeptAliveRequestsSentInsideTheWindowBehindAnotherThatStaysOpen(long beforeTheEnd) throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Duration window = ServiceRouteListener.LATE_ARRIVAL;
      long sendAt = window.toMillis() - beforeTheEnd;
      client.schedule(() -> send(connect(listener), request(listener, "earlier-" + beforeTheEnd)), Math.max(0, sendAt - 200),
          TimeUnit.MILLISECONDS);
      client.schedule(() -> send(connect(listener), request(listener, "late-" + beforeTheEnd)), sendAt, TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(window);

      assertThat(received)
          .anyMatch(request -> request.contains("earlier-" + beforeTheEnd))
          .anyMatch(request -> request.contains("late-" + beforeTheEnd));
    }
  }

  @Test
  void recordsRequestSentTwoSecondsAfterItsConnect() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket[] held = new Socket[1];
      client.schedule(() -> held[0] = connect(listener), 500, TimeUnit.MILLISECONDS);
      client.schedule(() -> send(held[0], request(listener, "idle-then-sent")), 2500, TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(ServiceRouteListener.LATE_ARRIVAL);

      assertThat(received)
          .anyMatch(request -> request.contains("idle-then-sent"));
    }
  }

  @Test
  void recordsRequestWhoseConnectionOpenedInsideTheWindowAndWhoseBytesCameAtItsEnd() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket[] held = new Socket[1];
      long window = ServiceRouteListener.LATE_ARRIVAL.toMillis();
      client.schedule(() -> {
        held[0] = connect(listener);
        send(held[0], "GET /");
      }, window - 1500, TimeUnit.MILLISECONDS);
      client.schedule(() -> send(held[0], "split HTTP/1.1\r\nHost: " + listener.host() + "\r\n\r\n"), window - 500,
          TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(ServiceRouteListener.LATE_ARRIVAL);

      assertThat(received)
          .anyMatch(request -> request.contains("GET /split"));
    }
  }

  @Test
  void recordsBodySentTwoSecondsAfterItsHead() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket[] held = new Socket[1];
      client.schedule(() -> {
        held[0] = connect(listener);
        send(held[0], "POST /upload HTTP/1.1\r\nHost: " + listener.host() + "\r\nContent-Length: 20\r\n\r\n");
      }, 500, TimeUnit.MILLISECONDS);
      client.schedule(() -> send(held[0], "slow-body-0123456789"), 2500, TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(ServiceRouteListener.LATE_ARRIVAL);

      assertThat(received)
          .anyMatch(request -> request.contains("POST /upload") && request.contains("slow-body-0123456789"));
    }
  }

  @Test
  void recordsMarkerAfterSixteenKibibytesOnOneConnection() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      String body = "x".repeat(16400) + "large-body-marker";
      String head = "POST /large HTTP/1.1\r\nHost: " + listener.host() + "\r\nContent-Length: " + body.length() + "\r\n\r\n";
      client.schedule(() -> send(connect(listener), head + body), 500, TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(ServiceRouteListener.LATE_ARRIVAL);

      assertThat(received)
          .anyMatch(request -> request.contains("large-body-marker"));
    }
  }

  @Test
  void recordsSecondKeptAliveRequestOnTheSameConnectionTwoSecondsLater() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket[] held = new Socket[1];
      client.schedule(() -> {
        held[0] = connect(listener);
        send(held[0], request(listener, "kept-first"));
      }, 500, TimeUnit.MILLISECONDS);
      client.schedule(() -> send(held[0], request(listener, "kept-second")), 2500, TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(ServiceRouteListener.LATE_ARRIVAL);

      assertThat(received)
          .anyMatch(request -> request.contains("kept-first") && request.contains("kept-second"));
    }
  }

  @Test
  void answersEachRequestOnConnectionItKeepsOpen() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, request(listener, "first"));
      String first = readReply(socket.getInputStream());
      send(socket, "POST /second HTTP/1.1\r\nHost: " + listener.host() + "\r\nContent-Length: 4\r\n\r\nbody");
      String second = readReply(socket.getInputStream());

      assertThat(List.of(first, second))
          .containsExactly(REPLY, REPLY);
    }
  }

  @Test
  void answersUploadThatAsksToContinueBeforeItsBodyIsSent() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, "POST /expect HTTP/1.1\r\nHost: " + listener.host() + "\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
      String interim = new String(socket.getInputStream()
          .readNBytes("HTTP/1.1 100 Continue\r\n\r\n".length()), StandardCharsets.US_ASCII);
      send(socket, "body");
      String reply = readReply(socket.getInputStream());

      assertThat(List.of(interim, reply))
          .containsExactly("HTTP/1.1 100 Continue\r\n\r\n", REPLY);
    }
  }

  @Test
  void answersUploadThatAsksToContinueButSendsItsBodyAtOnceWithoutContinue() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, "POST /expect HTTP/1.1\r\nHost: " + listener.host() + "\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\nbody");
      String reply = readReply(socket.getInputStream());
      socket.setSoTimeout(500);
      Throwable more = catchThrowable(() -> socket.getInputStream()
          .read());

      assertThat(reply)
          .isEqualTo(REPLY);
      assertThat(more)
          .isInstanceOf(SocketTimeoutException.class);
    }
  }

  @Test
  void answersUploadWithThreeDigitContentLengthOnlyOnceItsBodyHasArrived() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1000);

      send(socket, "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 200\r\n\r\n");
      Throwable early = catchThrowable(() -> socket.getInputStream()
          .read());
      send(socket, "b".repeat(200));
      String reply = readReply(socket.getInputStream());

      assertThat(early)
          .isInstanceOf(SocketTimeoutException.class);
      assertThat(reply)
          .isEqualTo(REPLY);
    }
  }

  @Test
  void answersChunkedRequestWhoseQuotedExtensionFillsTheParsersLineLimitThenTheNextRequest() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1500);

      send(socket, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4;a=\"" + "x".repeat(
          ServiceRouteExchange.HEAD_LIMIT - 8) + "\"\r\nbody\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n");
      String answered = readFor(socket);

      assertThat(answered)
          .isEqualTo(REPLY + REPLY);
    }
  }

  @Test
  void answersChunkedRequestOnlyOnceTheBlankLineAfterItsTrailerArrives() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1000);

      send(socket, "POST /chunked HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nX-Trailer: t\r\n");
      Throwable early = catchThrowable(() -> socket.getInputStream()
          .read());
      send(socket, "\r\n");
      String reply = readReply(socket.getInputStream());

      assertThat(early)
          .isInstanceOf(SocketTimeoutException.class);
      assertThat(reply)
          .isEqualTo(REPLY);
    }
  }

  @Test
  void answersChunkedRequestWhoseLastChunkLineAfterChunkDataReachesTheParsersLimit() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1500);

      send(socket, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n"
          + "0".repeat(ServiceRouteExchange.HEAD_LIMIT - 2) + "\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n");
      String answered = readFor(socket);

      assertThat(answered)
          .isEqualTo(REPLY + REPLY);
    }
  }

  @Test
  void answersChunkedRequestOnlyOnceItsLastChunkArrives() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1000);

      send(socket, "POST /chunked HTTP/1.1\r\nHost: " + listener.host() + "\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n");
      Throwable early = catchThrowable(() -> socket.getInputStream()
          .read());
      send(socket, "0\r\n\r\n");
      String reply = readReply(socket.getInputStream());

      assertThat(early)
          .isInstanceOf(SocketTimeoutException.class);
      assertThat(reply)
          .isEqualTo(REPLY);
    }
  }

  @Test
  void answersRequestWhoseHeadEndArrivesInTwoReads() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, "GET /split-end HTTP/1.1\r\nHost: " + listener.host() + "\r\n");
      ServiceRoutes.sleep(Duration.ofMillis(300));
      send(socket, "\r\n");
      String reply = readReply(socket.getInputStream());

      assertThat(reply)
          .isEqualTo(REPLY);
    }
  }

  @Test
  void closesEveryConnectionItAcceptedWhenItCloses() throws Exception {
    Socket socket;
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      socket = connect(listener);
      send(socket, "GET /");
      ServiceRoutes.sleep(Duration.ofMillis(300));
    }
    socket.setSoTimeout(3000);

    int read = socket.getInputStream()
        .read();

    assertThat(read)
        .isEqualTo(-1);
  }

  @Test
  void recordsEveryConnectionOfBurstThatArrivesJustBeforeTheWindowEnds() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      long window = ServiceRouteListener.LATE_ARRIVAL.toMillis();
      List<String> markers = IntStream.range(0, 12)
          .mapToObj(index -> "burst-" + index)
          .toList();
      client.schedule(() -> markers.forEach(marker -> send(connect(listener), request(listener, marker))), window - 400,
          TimeUnit.MILLISECONDS);

      List<String> received = listener.receivedAfter(ServiceRouteListener.LATE_ARRIVAL);

      assertThat(markers)
          .allSatisfy(marker -> assertThat(received)
              .anyMatch(request -> request.contains("/" + marker + " ")));
    }
  }

  @Test
  void answersShorterRequestPipelinedBehindLongerOne() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, "GET /a-much-longer-path-than-the-next HTTP/1.1\r\nHost: x\r\nX-Pad: " + "p".repeat(200) + "\r\n\r\n"
          + "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
      List<String> replies = List.of(readReply(socket.getInputStream()), readReply(socket.getInputStream()));

      assertThat(replies)
          .containsExactly(REPLY, REPLY);
    }
  }

  @Test
  void answersChunkedRequestWithEmptyBodyThenTheNextRequest() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n");
      List<String> replies = List.of(readReply(socket.getInputStream()), readReply(socket.getInputStream()));

      assertThat(replies)
          .containsExactly(REPLY, REPLY);
    }
  }

  @Test
  void recordsButDoesNotAnswerRequestWhoseHeadPassesTheParsersLimit() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1000);

      send(socket, "GET /long-head HTTP/1.1\r\nX-Pad: " + "p".repeat(ServiceRouteExchange.HEAD_LIMIT) + "\r\n\r\n");
      Throwable answer = catchThrowable(() -> socket.getInputStream()
          .read());
      List<String> received = listener.receivedAfter(Duration.ZERO);

      assertThat(answer)
          .isInstanceOf(SocketTimeoutException.class);
      assertThat(received)
          .anyMatch(request -> request.startsWith("GET /long-head ") && request.endsWith("\r\n\r\n"));
    }
  }

  static Stream<Arguments> framingsTheParserRefuses() {
    String chunked = "POST /refused HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
    String next = "GET /next HTTP/1.1\r\nHost: x\r\n\r\n";
    return Stream.of(
        Arguments.of("head ended by bare line feeds", "GET /refused HTTP/1.1\nHost: x\n\n"),
        Arguments.of("chunk size that is not hexadecimal", chunked + "zz\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk size ended by a bare line feed", chunked + "40\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk data followed by other bytes than a line end", chunked + "4\r\nbodyXY0\r\n\r\n" + next),
        Arguments.of("chunk size line past the parser's limit", chunked + "0".repeat(ServiceRouteExchange.HEAD_LIMIT + 1)
            + "\r\n\r\n" + next),
        Arguments.of("chunk size with a plus sign", chunked + "+4\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("last chunk size with a minus sign", chunked + "4\r\nbody\r\n-0\r\n\r\n" + next),
        Arguments.of("negative chunk size", chunked + "-1\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk size followed by a stray carriage return", chunked + "4\r\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk size followed by a vertical tab", chunked + "4\013\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk size followed by a space and no extension", chunked + "4 \r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk size of seventeen hexadecimal digits", chunked + "10000000000000000\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("chunk data followed by a bare line feed", chunked + "4\r\nbody\n0\r\n\r\n" + next),
        Arguments.of("chunk data followed by another byte and a line feed", chunked + "4\r\nbodyX\n0\r\n\r\n" + next),
        Arguments.of("trailer field ended by a bare line feed", chunked + "4\r\nbody\r\n0\r\nX-T: t\n\r\n" + next),
        Arguments.of("blank line after the last chunk that is a bare line feed", chunked + "4\r\nbody\r\n0\r\n\n" + next),
        Arguments.of("tab before the chunk size", chunked + "\t4\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("stray carriage return in an extension", chunked + "4;a\r\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("vertical tab in an extension", chunked + "4;a\013\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("byte 0x85 in an extension name", chunked + "4;a\205\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("two semicolons", chunked + "4;;\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("extension with no name before its value", chunked + "4;=x\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("extension name holding a byte that is no token", chunked + "4;@\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("unterminated quoted extension value", chunked + "4;a=\"x\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("stray carriage return in a quoted extension value", chunked + "4;a=\"x\ry\"\r\nbody\r\n0\r\n\r\n" + next),
        Arguments.of("trailer line that is not a field", chunked + "4\r\nbody\r\n0\r\nnot a field\r\n\r\n" + next),
        Arguments.of("trailer line folded onto the previous field", chunked + "4\r\nbody\r\n0\r\nA: 1\r\n folded\r\n\r\n" + next),
        Arguments.of("blank line after the last chunk with a stray carriage return", chunked + "4\r\nbody\r\n0\r\n\r\r\n" + next),
        Arguments.of("blank line after a trailer with a stray carriage return", chunked + "4\r\nbody\r\n0\r\nT: v\r\n\r\r\n" + next),
        Arguments.of("blank line after the last chunk that is a space", chunked + "4\r\nbody\r\n0\r\n \r\n" + next)
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("framingsTheParserRefuses")
  void recordsButDoesNotAnswerRequestWhoseFramingTheParserRefuses(String shape, String request) throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1000);

      send(socket, request);
      Throwable answer = catchThrowable(() -> socket.getInputStream()
          .read());
      List<String> received = listener.receivedAfter(Duration.ZERO);

      assertThat(answer)
          .isInstanceOf(SocketTimeoutException.class);
      assertThat(received)
          .contains(request);
    }
  }

  @Test
  void closeWaitsForTheSenderEvidenceItsConnectionsStarted() throws Exception {
    Set<String> before = inputFiles();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      for (int index = 0; index < 12; index++) {
        send(connect(listener), request(listener, "evidence-" + index));
      }
    }

    assertThat(inputFiles())
        .isEqualTo(before);
  }

  @Test
  void closeWaitsForTheSenderEvidenceOfEveryConnectionAcceptedAsItCloses() throws Exception {
    Set<String> before = inputFiles();
    List<Set<String>> afterEachClose = new ArrayList<>();
    for (int round = 0; round < 100; round++) {
      try (ServiceRouteListener listener = ServiceRouteListener.open()) {
        for (int index = 0; index < 12; index++) {
          send(connect(listener), request(listener, "round-" + round + "-" + index));
        }
      }
      afterEachClose.add(inputFiles());
    }

    assertThat(afterEachClose)
        .allSatisfy(after -> assertThat(after)
            .isEqualTo(before));
  }

  @Test
  void endsTheAnswerWriterOfEveryConnectionOnceTheConnectionEnds() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      for (int index = 0; index < 10; index++) {
        Socket socket = connect(listener);
        send(socket, request(listener, "writer-" + index));
        readReply(socket.getInputStream());
        socket.close();
      }
      ServiceRoutes.sleep(Duration.ofSeconds(1));

      assertThat(answerWriters())
          .isZero();
    }
  }

  private static long answerWriters() {
    return Thread.getAllStackTraces()
        .values()
        .stream()
        .filter(stack -> Stream.of(stack)
            .anyMatch(frame -> frame.getClassName()
                .equals(ServiceRouteListener.class.getName()) && frame.getMethodName()
                .equals("answer")))
        .count();
  }

  private static Set<String> inputFiles() throws IOException {
    try (Stream<Path> temporary = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
      return temporary.map(entry -> String.valueOf(entry.getFileName()))
          .filter(name -> name.startsWith("warden-test-input-"))
          .collect(Collectors.toSet());
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "last chunk with leading zeros|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n000\r\n\r\n",
      "terminator inside chunk data|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n\r\n0\r\n\r\nX\r\n0\r\n\r\n",
      "chunk extension|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nbody\r\n0;ext=1\r\n\r\n",
      "space before chunk extension|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4 ;name=value\r\nbody\r\n0\r\n\r\n",
      "tab before chunk extension|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\t;a=b\r\nbody\r\n0\r\n\r\n",
      "quoted chunk extension holding a semicolon|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
          + "4;a=\"x;y\"\r\nbody\r\n0\r\n\r\n",
      "leading space before the chunk size|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\nbody\r\n0\r\n\r\n",
      "semicolon without extension name|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4;\r\nbody\r\n0\r\n\r\n",
      "quoted extension value holding an escaped quote|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
          + "4;a=\"x\\\"y\"\r\nbody\r\n0\r\n\r\n",
      "quoted extension value holding a byte above 0x7f|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
          + "4;a=\"x\205y\"\r\nbody\r\n0\r\n\r\n",
      "extensions with blanks around their equals signs|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
          + "4;a = b ;c\t=\t\"d\"\r\nbody\r\n0\r\n\r\n",
      "two trailer fields|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nA: 1\r\nB: 2\r\n\r\n",
      "chunk size with leading zeros|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n000b\r\n0123456789a\r\n0\r\n\r\n",
      "many chunks|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n1\r\nb\r\n2\r\ncd\r\n0\r\n\r\n",
      "last chunk with extension and trailer|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
          + "4\r\nbody\r\n0;x\r\nT: v\r\n\r\n",
      "trailer|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\nX-Trailer: t\r\n\r\n",
      "upper case chunk size|POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n"
  })
  void answersChunkedRequestOnceThenTheNextRequest(String shape) throws Exception {
    String request = shape.substring(shape.indexOf('|') + 1);
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(1500);

      send(socket, request + "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
      String answered = readFor(socket);

      assertThat(answered)
          .isEqualTo(REPLY + REPLY);
    }
  }

  private static String readFor(Socket socket) throws IOException {
    StringBuilder seen = new StringBuilder();
    byte[] buffer = new byte[4096];
    try {
      int read;
      while ((read = socket.getInputStream()
          .read(buffer)) > 0) {
        seen.append(new String(buffer, 0, read, StandardCharsets.ISO_8859_1));
      }
    } catch (SocketTimeoutException _) {
      return seen.toString();
    }
    return seen.toString();
  }

  @Test
  void recordsConnectionUpToItsByteBoundExactly() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      byte[] bound = new byte[ServiceRouteListener.CONNECTION_LIMIT];
      Arrays.fill(bound, (byte) 'y');

      socket.getOutputStream()
          .write(bound);
      List<Integer> lengths = listener.receivedAfter(Duration.ofSeconds(2))
          .stream()
          .map(String::length)
          .toList();

      assertThat(lengths)
          .containsExactly(ServiceRouteListener.CONNECTION_LIMIT);
    }
  }

  @Test
  void failsLoudlyOnceConnectionSendsPastItsByteBound() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      byte[] beyond = new byte[ServiceRouteListener.CONNECTION_LIMIT + 1];
      Arrays.fill(beyond, (byte) 'y');
      try {
        socket.getOutputStream()
            .write(beyond);
      } catch (IOException _) {
        socket.close();
      }

      Throwable read = catchThrowable(() -> listener.receivedAfter(Duration.ofSeconds(2)));
      String afterTheBound = endOf(socket);

      assertThat(read)
          .isInstanceOf(AssertionError.class)
          .hasMessageContaining(String.valueOf(ServiceRouteListener.CONNECTION_LIMIT));
      assertThat(afterTheBound)
          .isIn("closed", "reset");
    }
  }

  @Test
  void recordsTenConnectionsEachJustUnderTheBoundWithinTheTestHeap() throws Exception {
    int each = ServiceRouteListener.CONNECTION_LIMIT - 4096;
    byte[] fill = new byte[each];
    Arrays.fill(fill, (byte) 'z');
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      List<String> markers = IntStream.range(0, 10)
          .mapToObj(index -> "near-bound-" + index + "-end")
          .toList();
      for (String marker : markers) {
        Socket socket = connect(listener);
        client.execute(() -> sendBody(socket, "POST /near HTTP/1.1\r\nHost: x\r\nContent-Length: " + (each + marker.length())
            + "\r\n\r\n", fill, marker));
      }

      List<String> received = listener.receivedAfter(Duration.ofSeconds(8));

      assertThat(markers)
          .allSatisfy(marker -> assertThat(received)
              .anyMatch(request -> request.endsWith(marker)));
    }
  }

  @Test
  void recordsThirtyConcurrentConnectionsOfSixtyFourKibibytesWhole() throws Exception {
    byte[] fill = new byte[64 * 1024];
    Arrays.fill(fill, (byte) 'z');
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      List<String> markers = IntStream.range(0, 30)
          .mapToObj(index -> "connection-" + index + "-end")
          .toList();
      for (String marker : markers) {
        Socket socket = connect(listener);
        client.execute(() -> sendBody(socket, "POST /many HTTP/1.1\r\nHost: x\r\nContent-Length: " + (fill.length + marker.length())
            + "\r\n\r\n", fill, marker));
      }

      List<String> received = listener.receivedAfter(Duration.ofSeconds(4));

      assertThat(markers)
          .allSatisfy(marker -> assertThat(received)
              .anyMatch(request -> request.endsWith(marker)));
    }
  }

  @Test
  void keepsRecordingKeptAliveConnectionWhoseClientNeverReadsItsReplies() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      String requests = "GET /p HTTP/1.1\r\nHost: x\r\n\r\n".repeat(100_000) + request(listener, "after-unread-replies");
      client.execute(() -> send(socket, requests));

      List<String> received = listener.receivedAfter(Duration.ofSeconds(8));

      assertThat(received)
          .anyMatch(recorded -> recorded.contains("/after-unread-replies "));
    }
  }

  @Test
  void sendsContinueToChunkedUploadThatAsksForIt() throws Exception {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Socket socket = connect(listener);
      socket.setSoTimeout(3000);

      send(socket, "POST /chunked-expect HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n");
      String interim = new String(socket.getInputStream()
          .readNBytes("HTTP/1.1 100 Continue\r\n\r\n".length()), StandardCharsets.US_ASCII);

      assertThat(interim)
          .isEqualTo("HTTP/1.1 100 Continue\r\n\r\n");
    }
  }

  @Test
  void closeEndsEveryConnectionItAcceptedBeforeIt() throws Exception {
    int leftOpen = 0;
    for (int round = 0; round < 200; round++) {
      Socket socket;
      try (ServiceRouteListener listener = ServiceRouteListener.open()) {
        socket = connect(listener);
      }
      socket.setSoTimeout(1000);
      try {
        if (socket.getInputStream()
            .read() != -1) {
          leftOpen++;
        }
      } catch (SocketTimeoutException _) {
        leftOpen++;
      } catch (IOException _) {
        continue;
      }
    }

    assertThat(leftOpen)
        .isZero();
  }

  private static void sendBody(Socket socket, String head, byte[] body, String marker) {
    try {
      OutputStream out = socket.getOutputStream();
      out.write(head.getBytes(StandardCharsets.US_ASCII));
      out.write(body);
      out.write(marker.getBytes(StandardCharsets.US_ASCII));
      out.flush();
    } catch (IOException unexpected) {
      throw new UncheckedIOException(unexpected);
    }
  }

  private static String endOf(Socket socket) {
    try {
      socket.setSoTimeout(2000);
      return socket.getInputStream()
          .read() == -1 ? "closed" : "answered";
    } catch (SocketTimeoutException _) {
      return "open";
    } catch (IOException _) {
      return "reset";
    }
  }

  private static String request(ServiceRouteListener listener, String marker) {
    return "GET /" + marker + " HTTP/1.1\r\nHost: " + listener.host() + "\r\nConnection: keep-alive\r\n\r\n";
  }

  private static String readReply(InputStream in) throws IOException {
    return new String(in.readNBytes(REPLY.length()), StandardCharsets.US_ASCII);
  }

  private Socket connect(ServiceRouteListener listener) {
    try {
      Socket socket = new Socket(listener.host(), listener.port());
      synchronized (opened) {
        opened.add(socket);
      }
      return socket;
    } catch (IOException unexpected) {
      throw new UncheckedIOException(unexpected);
    }
  }

  private static void send(Socket socket, String text) {
    try {
      OutputStream out = socket.getOutputStream();
      out.write(text.getBytes(StandardCharsets.ISO_8859_1));
      out.flush();
    } catch (IOException unexpected) {
      throw new UncheckedIOException(unexpected);
    }
  }
}
