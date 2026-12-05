package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class ReadWholeUploadHeldAnswerTest {

  private static final int ATTEMPTS = 10;
  private static final int TRIES_TO_REACH_THE_STATE = 20;
  private static final long GATE_SECONDS = 10;
  private static final long CELL_BUDGET_MILLIS = 80_000;
  private static final long ROW_BUDGET_MILLIS = 25_000;
  private static final int FEW_TRIES = 3;
  private static final long POLL_MILLIS = 2;
  private static final int ANSWER_STATUS = 413;
  private static final String BODYLESS_ANSWER = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n";
  private static final String CLOSED = "413, close, then the end";

  static Stream<Arguments> uploadsTheProxyReadsWhole() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(5, 4096)
            .flatMap(bytes -> Stream.of(
                Arguments.of(connector, "counted", bytes, ReadWholeUpload.counted(bytes)),
                Arguments.of(connector, "chunked", bytes, ReadWholeUpload.chunked(bytes))
            )));
  }

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("uploadsTheProxyReadsWhole")
  @Timeout(120)
  void saysCloseAndEndsTheConnectionOnTheOriginsAnswerCommittedAfterTheUploadReadWholeFailed(
      ProxyConnector connector,
      String framing,
      int bytes,
      ReadWholeUpload upload,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> seen = new ArrayList<>();
    long deadline = deadlineIn(CELL_BUDGET_MILLIS);
    for (int attempt = 0; attempt < ATTEMPTS && (seen.isEmpty() || CLOSED.equals(seen.getLast())); attempt++) {
      int number = attempt;
      seen.add(reachedOutcome(deadline, TRIES_TO_REACH_THE_STATE, tried -> heldTry(
          connector, upload, Files.createDirectory(socketDirectory.resolve("attempt-" + number + "-" + tried)),
          plainOrigin(BODYLESS_ANSWER), upload.rest(), deadline
      )));
    }

    assertThat(seen)
        .containsOnly(CLOSED)
        .hasSize(ATTEMPTS);
  }

  @Test
  @Timeout(60)
  void repeatsaMissedTryUntilOneReachesTheStateAndJudgesOnlyTheReachedTry(@TempDir Path directory) throws Exception {
    ReadWholeUpload upload = ReadWholeUpload.chunked(4096);
    List<String> judged = new ArrayList<>();
    long deadline = deadlineIn(ROW_BUDGET_MILLIS);

    String outcome = reachedOutcome(deadline, TRIES_TO_REACH_THE_STATE, tried -> {
      HeldReadWholeTry one = heldTry(ProxyConnector.TCP, upload, Files.createDirectory(directory.resolve("try-" + tried)),
          MissSentThenReachOrigin.start(BODYLESS_ANSWER, tried == 0), upload.rest(), deadline);
      judged.add(one.reached() ? "judged " + one.outcome() : "missed " + one.missing());
      return one;
    });

    assertThat(judged)
        .hasSizeGreaterThanOrEqualTo(2);
    assertThat(judged.getFirst())
        .startsWith("missed")
        .contains("sent");
    assertThat(judged.getLast())
        .isEqualTo("judged " + CLOSED);
    assertThat(outcome)
        .isEqualTo(CLOSED);
  }

  @Test
  @Timeout(60)
  void failsWhenNoTryEverReachesTheStateInsteadOfReadingaCloseThatNeverHappened(@TempDir Path directory)
      throws Exception {
    ReadWholeUpload upload = ReadWholeUpload.chunked(4096);
    long deadline = deadlineIn(ROW_BUDGET_MILLIS);

    String outcome = reachedOutcome(deadline, FEW_TRIES, tried -> heldTry(ProxyConnector.TCP, upload,
        Files.createDirectory(directory.resolve("miss-" + tried)), MissSentThenReachOrigin.start(BODYLESS_ANSWER, true),
        upload.rest(), deadline));

    assertThat(outcome)
        .isNotEqualTo(CLOSED)
        .startsWith("no attempt reached the state");
  }

  @Test
  @Timeout(60)
  void countsaTryWhoseRequestWasNeverReadWholeAsMissedAndNeverJudgesIt(@TempDir Path directory) throws Exception {
    ReadWholeUpload upload = new ReadWholeUpload(
        "POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 4096\r\n\r\n",
        "a".repeat(4094), 4094, "aa"
    );

    HeldReadWholeTry withheld = heldTry(ProxyConnector.TCP, upload, directory, plainOrigin(BODYLESS_ANSWER), "a",
        deadlineIn(ROW_BUDGET_MILLIS));

    assertThat(withheld)
        .isEqualTo(HeldReadWholeTry.missed("the request was not read whole"));
  }

  @Test
  @Timeout(10)
  void namesTheMissWhenTheCellDeadlineHasPassedBeforeAnyTry() throws Exception {
    List<Integer> started = new ArrayList<>();

    String outcome = reachedOutcome(deadlineIn(0), TRIES_TO_REACH_THE_STATE, tried -> {
      started.add(tried);
      return HeldReadWholeTry.reached(CLOSED);
    });

    assertThat(started)
        .isEmpty();
    assertThat(outcome)
        .isEqualTo("no attempt reached the state in 0 tries []");
  }

  private static long deadlineIn(long millis) {
    return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
  }

  private static String reachedOutcome(long deadline, int tries, HeldReadWholeTrySource source) throws Exception {
    List<String> missing = new ArrayList<>();
    for (int tried = 0; tried < tries && System.nanoTime() < deadline; tried++) {
      HeldReadWholeTry one = source.run(tried);
      if (one.reached()) {
        return one.outcome();
      }
      missing.add(one.missing());
    }
    return "no attempt reached the state in " + missing.size() + " tries " + missing;
  }

  private static HeldReadWholeTry heldTry(ProxyConnector connector, ReadWholeUpload upload, Path socketDirectory,
      HeldAnswerOrigin origin, String restSent, long deadline) throws Exception {
    Server proxyServer = new Server();
    AtomicLong uploaded = new AtomicLong();
    AtomicBoolean reportedSent = new AtomicBoolean();
    CountDownLatch uploadFailed = new CountDownLatch(1);
    try (
        HeldAnswerOrigin held = origin;
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), line -> {
            }, held.resolver(), proxyServer
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory);
        SuccessHoldingProtocolHandler hold = new SuccessHoldingProtocolHandler(ANSWER_STATUS)
    ) {
      for (HttpClient client : proxyServer.getContainedBeans(HttpClient.class)) {
        client.getRequestListeners()
            .addContentListener((request, content) -> uploaded.addAndGet(content.remaining()));
        client.getRequestListeners()
            .addSuccessListener(request -> reportedSent.set(true));
        client.getRequestListeners()
            .addFailureListener((request, failure) -> uploadFailed.countDown());
        client.getProtocolHandlers()
            .put(hold);
      }
      conversation.send(upload.head() + upload.first());
      if (!awaitUploaded(uploaded, upload.firstBodyBytes(), deadline)) {
        return HeldReadWholeTry.missed("the first part was never read, " + uploaded.get() + " body bytes counted");
      }
      held.answer();
      String waitForHold = await(hold::held, reportedSent, uploaded, deadline, "the answer was never held");
      if (waitForHold != null) {
        return HeldReadWholeTry.missed(waitForHold);
      }
      if (!held.resetTheConnection(secondsLeft(deadline))) {
        return HeldReadWholeTry.missed("the origin never reset");
      }
      conversation.send(restSent);
      String waitForFail = await(() -> uploadFailed.getCount() == 0, reportedSent, uploaded, deadline,
          "the upload never failed");
      if (waitForFail != null) {
        return HeldReadWholeTry.missed(waitForFail);
      }
      if (!HeldUploadOrigin.awaitTheWholeRequestRead(proxyServer, upload.requestBytes())) {
        return HeldReadWholeTry.missed("the request was not read whole");
      }
      if (reportedSent.get()) {
        return HeldReadWholeTry.missed(sentAfter(uploaded));
      }
      hold.close();
      String outcome = SandboxProxyWrittenAnswerTest.outcome(conversation);
      return hold.committedBeforeRelease()
          ? HeldReadWholeTry.reached("committed before release: " + outcome)
          : HeldReadWholeTry.reached(outcome);
    }
  }

  private static String await(BooleanSupplier reached, AtomicBoolean reportedSent, AtomicLong uploaded, long cellDeadline,
      String timedOut) throws InterruptedException {
    long deadline = gateDeadline(cellDeadline);
    while (!reached.getAsBoolean()) {
      if (reportedSent.get()) {
        return sentAfter(uploaded);
      }
      if (System.nanoTime() >= deadline) {
        return timedOut;
      }
      TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
    }
    return null;
  }

  private static boolean awaitUploaded(AtomicLong uploaded, long bytes, long cellDeadline) throws InterruptedException {
    long deadline = gateDeadline(cellDeadline);
    while (uploaded.get() < bytes) {
      if (System.nanoTime() >= deadline) {
        return false;
      }
      TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
    }
    return true;
  }

  private static String sentAfter(AtomicLong uploaded) {
    return "the upload reported sent after " + uploaded.get() + " body bytes";
  }

  private static long gateDeadline(long cellDeadline) {
    return Math.min(System.nanoTime() + TimeUnit.SECONDS.toNanos(GATE_SECONDS), cellDeadline);
  }

  private static long secondsLeft(long cellDeadline) {
    long left = TimeUnit.NANOSECONDS.toSeconds(cellDeadline - System.nanoTime()) + 1;
    return Math.clamp(left, 1, GATE_SECONDS);
  }

  private static HeldAnswerOrigin plainOrigin(String answer) throws IOException {
    AnsweringThenResettingOrigin delegate = AnsweringThenResettingOrigin.start(answer);
    return new HeldAnswerOrigin() {
      @Override
      public SocketAddressResolver resolver() {
        return delegate.resolver();
      }

      @Override
      public void answer() {
        delegate.answer();
      }

      @Override
      public boolean resetTheConnection(long seconds) throws InterruptedException {
        return delegate.resetTheConnection(seconds);
      }

      @Override
      public void close() throws IOException {
        delegate.close();
      }
    };
  }
}
