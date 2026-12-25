package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.transport.HttpRequest;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.http.HttpVersion;
import org.eclipse.jetty.http.MetaData;
import org.eclipse.jetty.io.ByteArrayEndPoint;
import org.eclipse.jetty.server.HttpStream;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ClientExchangeTest {

  private static final String SUBJECT = "HTTP GET http://a.example/";
  private static final String CLOSED = " failed-without-answer the sandbox proxy closed";
  private static final String GONE = " failed-without-answer the client's connection ended";
  private static final String PROXY_ENDED = " failed-without-answer the sandbox proxy ended the connection";
  private static final String REFUSED = "HTTP GET http://bad.example:99999/";
  private static final int HEAD_BYTES = 10;
  private static final IllegalStateException CUT = new IllegalStateException("not sent");
  private static final HttpClient CLIENT = new HttpClient();
  private static final MetaData.Request GET = new MetaData.Request(
      "GET", HttpURI.from("http://a.example/"), HttpVersion.HTTP_1_1, HttpFields.EMPTY
  );

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final AtomicReference<OptionalLong> closing = new AtomicReference<>(OptionalLong.empty());
  private final ExchangeLines exchangeLines = new ExchangeLines(lines::add, closing::get);
  private final ClientWrites writes = new ClientWrites(new Utf8HostRequestStream(8192, HttpCompliance.RFC9110), () -> {});
  private final ClientExchange exchange = exchangeAt(1);

  @Test
  void namesaRefusalOnlyOnceTheWriteCarryingItsHeadCompleted() {
    exchange.refused(SUBJECT, "403 no");
    exchange.sending(response(403, 5));
    ByteBuffer[] answer = {buffer(HEAD_BYTES), buffer(5)};
    Callback write = writes.tracked(Callback.NOOP, answer);

    assertThat(lines)
        .isEmpty();

    consumed(write, answer);
    exchange.sent(true);

    assertThat(lines)
        .containsExactly(SUBJECT + " refused=403 no");
  }

  @Test
  void saysaRefusalWasNotWrittenWhenItsHeadWasCutAndNamesTheClientsSide() {
    exchange.refused(SUBJECT, "403 no");
    exchange.sending(response(403, 5));
    ByteBuffer head = buffer(HEAD_BYTES);
    Callback write = writes.tracked(Callback.NOOP, head, buffer(5));

    head.position(HEAD_BYTES - 1);
    write.failed(new IllegalStateException("cut"));
    exchange.notSent(true, CUT);

    assertThat(lines)
        .containsExactly(SUBJECT + GONE);
  }

  @Test
  void namesTheProxysOwnCloseForAnAnswerItCouldNotWriteWhileClosing() {
    closing.set(OptionalLong.of(EventOrder.next()));
    exchange.denied(SUBJECT);
    exchange.sending(response(403, 5));
    writes.tracked(Callback.NOOP, buffer(HEAD_BYTES))
        .failed(new IllegalStateException("closed"));
    exchange.notSent(true, CUT);

    assertThat(lines)
        .containsExactly(SUBJECT + CLOSED);
  }

  @Test
  void namesaDenialOnceIts403IsWritten() {
    exchange.denied(SUBJECT);
    exchange.sending(response(403, 5));
    whole(buffer(HEAD_BYTES), buffer(5));
    exchange.sent(true);

    assertThat(lines)
        .containsExactly(SUBJECT + " decision=DENY");
  }

  @Test
  void writesNoFailureForaMessageWhoseContentLengthReachedTheKernel() {
    exchange.sending(response(200, 2));
    whole(buffer(HEAD_BYTES), buffer(2));
    exchange.sent(false);
    exchange.failedAfterHead(SUBJECT, "closed before the response ended");
    exchange.ended();

    assertThat(lines)
        .isEmpty();
  }

  @Test
  void namesTheStatusItWroteForaFailureAfterTheHeadBeforeTheContentEnded() {
    exchange.sending(response(200, 3));
    whole(buffer(HEAD_BYTES), buffer(2));
    exchange.sent(false);
    exchange.failedAfterHead(SUBJECT, "closed before the response ended");

    assertThat(lines)
        .containsExactly(SUBJECT + " failed-after-head 200 closed before the response ended");
  }

  @Test
  void namesTheClientsSideForaFailureAfterTheHeadWhenaWriteToTheClientFailed() {
    exchange.sending(response(200, 100));
    whole(buffer(HEAD_BYTES), buffer(2));
    exchange.sent(false);
    exchange.sending(null);
    writes.tracked(Callback.NOOP, buffer(50))
        .failed(new IllegalStateException("reset"));
    exchange.notSent(false, CUT);
    exchange.failedAfterHead(SUBJECT, "closed before the response ended");

    assertThat(lines)
        .containsExactly(SUBJECT + " failed-after-head 200 the client's connection ended");
  }

  @Test
  void writesaFailureAfterTheHeadOnlyOnceTheWriteStillPendingSettles() {
    exchange.sending(response(200, 100));
    ByteBuffer[] answer = {buffer(HEAD_BYTES), buffer(2)};
    Callback write = writes.tracked(Callback.NOOP, answer);
    exchange.failedAfterHead(SUBJECT, "closed before the response ended");

    assertThat(lines)
        .isEmpty();

    consumed(write, answer);
    exchange.sent(false);

    assertThat(lines)
        .containsExactly(SUBJECT + " failed-after-head 200 closed before the response ended");
  }

  @Test
  void endsAnExchangeThatClaimedNoLineAndWroteNothingUnanswered() {
    exchange.ended();

    assertThat(lines)
        .containsExactly(SUBJECT + GONE);
  }

  @Test
  void endsAnExchangeThatClaimedNoLineAfterItsHeadWithTheStatusItWrote() {
    exchange.sending(response(200, 100));
    whole(buffer(HEAD_BYTES));
    exchange.sent(false);
    exchange.ended();

    assertThat(lines)
        .containsExactly(SUBJECT + " failed-after-head 200 the client's connection ended");
  }

  @Test
  void endsaWholeAnswerWithNoLine() {
    exchange.sending(response(200, -1));
    whole(buffer(HEAD_BYTES), buffer(7));
    exchange.sent(true);
    exchange.ended();

    assertThat(lines)
        .isEmpty();
  }

  @Test
  void writesOneLinePerExchangeWhateverClaimsCome() {
    exchange.unanswered(SUBJECT, "the sandbox proxy closed");
    exchange.refused(SUBJECT, "502 late");
    exchange.unanswered(SUBJECT, "again");
    exchange.ended();

    assertThat(lines)
        .containsExactly(SUBJECT + CLOSED);
  }

  @Test
  void keepsTheFirstClaimOfAnExchange() {
    exchange.refused(SUBJECT, "400 first");
    exchange.refused(SUBJECT, "502 second");
    exchange.unanswered(SUBJECT, "third");
    exchange.sending(response(400, 0));
    whole(buffer(HEAD_BYTES));
    exchange.sent(true);

    assertThat(lines)
        .containsExactly(SUBJECT + " refused=400 first");
  }

  @Test
  void endsEveryExchangeNotYetSettledAtCloseAndNoOther() {
    ClientExchange settledOne = exchangeAt(2);
    settledOne.unanswered("HTTP GET http://b.example/", "the sandbox proxy closed");
    closing.set(OptionalLong.of(EventOrder.next()));

    exchangeLines.endEveryUnsettled();
    exchangeLines.endEveryUnsettled();

    assertThat(lines)
        .containsExactlyInAnyOrder("HTTP GET http://b.example/" + CLOSED, SUBJECT + CLOSED);
  }

  @ParameterizedTest(name = "the close sweep before its failed write {0}")
  @ValueSource(booleans = {true, false})
  void namesTheProxysOwnEndForaRefusalWhoseConnectionTheProxyEndedBeforeTheCloseBegan(boolean sweptFirst) {
    Utf8HostEndPoint connection = WrappedEndPoints.over(new ByteArrayEndPoint());
    ClientExchange dropped = new ClientExchange(2, connection.writes(), exchangeLines, REFUSED, Optional.empty());
    exchangeLines.opened(dropped);
    dropped.refused(REFUSED, "400 Bad port");
    dropped.sending(response(400, 5));
    Callback page = connection.writes()
        .tracked(Callback.NOOP, buffer(HEAD_BYTES));

    connection.close(null);
    closing.set(OptionalLong.of(EventOrder.next()));
    settle(dropped, page, sweptFirst);

    assertThat(lines)
        .filteredOn(line -> line.startsWith(REFUSED))
        .containsExactly(REFUSED + PROXY_ENDED);
  }

  @ParameterizedTest(name = "the close sweep before its failed write {0}")
  @ValueSource(booleans = {true, false})
  void namesTheProxysCloseForaRefusalWhoseConnectionTheCloseEnded(boolean sweptFirst) {
    Utf8HostEndPoint connection = WrappedEndPoints.over(new ByteArrayEndPoint());
    ClientExchange closed = new ClientExchange(2, connection.writes(), exchangeLines, REFUSED, Optional.empty());
    exchangeLines.opened(closed);
    closed.refused(REFUSED, "400 Bad port");
    closed.sending(response(400, 5));
    Callback page = connection.writes()
        .tracked(Callback.NOOP, buffer(HEAD_BYTES));

    closing.set(OptionalLong.of(EventOrder.next()));
    connection.close(null);
    settle(closed, page, sweptFirst);

    assertThat(lines)
        .filteredOn(line -> line.startsWith(REFUSED))
        .containsExactly(REFUSED + CLOSED);
  }

  @Test
  void keepsTheMomentTheProxyFirstEndedaConnectionThoughTheCloseEndsItAgain() {
    Utf8HostEndPoint connection = WrappedEndPoints.over(new ByteArrayEndPoint());
    ClientExchange dropped = new ClientExchange(2, connection.writes(), exchangeLines, REFUSED, Optional.empty());
    exchangeLines.opened(dropped);
    dropped.refused(REFUSED, "400 Bad port");
    dropped.sending(response(400, 5));

    connection.close(null);
    closing.set(OptionalLong.of(EventOrder.next()));
    connection.close(null);
    exchangeLines.endEveryUnsettled();
    dropped.notSent(true, CUT);

    assertThat(lines)
        .filteredOn(line -> line.startsWith(REFUSED))
        .containsExactly(REFUSED + PROXY_ENDED);
  }

  @ParameterizedTest(name = "the proxy's end first {0}")
  @ValueSource(booleans = {true, false})
  void namesWhicheverCameFirstWhenTheEndAndTheCloseBothLandWhileaLineSettles(boolean endFirst) {
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.empty(), "landing while settling");
    Utf8HostEndPoint connection = WrappedEndPoints.over(new ByteArrayEndPoint());
    AtomicBoolean firstRead = new AtomicBoolean(true);
    ExchangeLines landing = new ExchangeLines(lines::add, () -> {
      if (firstRead.getAndSet(false)) {
        if (endFirst) {
          connection.close(null);
          decisions.close();
        } else {
          decisions.close();
          connection.close(null);
        }
      }
      return decisions.closedAt();
    });
    ClientExchange dropped = new ClientExchange(1, connection.writes(), landing, REFUSED, Optional.empty());
    landing.opened(dropped);
    dropped.refused(REFUSED, "400 Bad port");
    dropped.sending(response(400, 5));
    Callback page = connection.writes()
        .tracked(Callback.NOOP, buffer(HEAD_BYTES));

    page.failed(new IllegalStateException("cut"));
    dropped.notSent(true, CUT);

    assertThat(lines)
        .containsExactly(REFUSED + (endFirst ? PROXY_ENDED : CLOSED));
  }

  @Test
  void keepsTheMomentTheProxysCloseFirstBeganThoughItClosesAgainAfterTheConnectionEnded() {
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.empty(), "closing twice");
    ExchangeLines closingLines = new ExchangeLines(lines::add, decisions::closedAt);
    Utf8HostEndPoint connection = WrappedEndPoints.over(new ByteArrayEndPoint());
    ClientExchange closed = new ClientExchange(1, connection.writes(), closingLines, REFUSED, Optional.empty());
    closingLines.opened(closed);
    closed.refused(REFUSED, "400 Bad port");
    closed.sending(response(400, 5));

    decisions.close();
    connection.close(null);
    decisions.close();
    closingLines.endEveryUnsettled();
    closed.notSent(true, CUT);

    assertThat(lines)
        .containsExactly(REFUSED + CLOSED);
  }

  @Test
  void saysaRefusalWasNotWrittenWhenItsSendFailedBeforeAnyByteReachedTheSocket() {
    exchange.refused(SUBJECT, "403 no");
    exchange.sending(response(403, 5));
    exchange.notSent(true, CUT);
    exchange.ended();

    assertThat(lines)
        .containsExactly(SUBJECT + GONE);
  }

  @Test
  void keepsaHeadWhoseRequestJettyReadsToItsEnd() {
    SentStream wrapped = new SentStream();

    new ClientStream(wrapped, exchange, () -> true, () -> {})
        .send(GET, response(200, 0), true, null, Callback.NOOP);

    assertThat(wrapped.heads())
        .singleElement()
        .satisfies(head -> assertThat(head.getHttpFields()
            .contains(HttpHeader.CONNECTION))
            .isFalse());
  }

  @Test
  void saysCloseOnaHeadWhoseRequestJettyCannotReadToItsEnd() {
    SentStream wrapped = new SentStream(CUT);

    new ClientStream(wrapped, exchange, () -> true, () -> {})
        .send(GET, response(403, 0), true, null, Callback.NOOP);

    assertThat(wrapped.heads())
        .singleElement()
        .satisfies(head -> assertThat(head.getHttpFields()
            .get(HttpHeader.CONNECTION))
            .isEqualTo("close"));
  }

  @Test
  void saysCloseWithoutReadingTheRequestWhileItsUploadIsNotReportedSent() {
    SentStream wrapped = new SentStream();
    UntypedRequestContent.forward(CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody()), exchange);

    new ClientStream(wrapped, exchange, () -> true, () -> {})
        .send(GET, response(200, 0), true, null, Callback.NOOP);

    assertThat(wrapped.heads())
        .singleElement()
        .satisfies(head -> assertThat(head.getHttpFields()
            .get(HttpHeader.CONNECTION))
            .isEqualTo("close"));
    assertThat(wrapped.consumed())
        .isZero();
  }

  @Test
  void keepsaHeadOnceItsUploadIsReportedSentAndJettyReadsTheRequestToItsEnd() {
    SentStream wrapped = new SentStream();
    HttpRequest upload = (HttpRequest) CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody());
    UntypedRequestContent.forward(upload, exchange);
    upload.notifySuccess();

    new ClientStream(wrapped, exchange, () -> true, () -> {})
        .send(GET, response(200, 0), true, null, Callback.NOOP);

    assertThat(wrapped.heads())
        .singleElement()
        .satisfies(head -> assertThat(head.getHttpFields()
            .contains(HttpHeader.CONNECTION))
            .isFalse());
  }

  @Test
  void endsNoRequestWhoseUploadIsNotReportedSentWithoutReadingItAndReadsaSettledOneOnce() {
    UntypedRequestContent.forward(CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody()), exchange);
    ClientExchange settled = exchangeAt(2);
    HttpRequest upload = (HttpRequest) CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody());
    UntypedRequestContent.forward(upload, settled);
    upload.notifySuccess();
    SentStream unsettledStream = new SentStream();
    SentStream settledStream = new SentStream();

    assertThat(exchange.requestEnded(unsettledStream))
        .isFalse();
    assertThat(unsettledStream.consumed())
        .isZero();
    assertThat(settled.requestEnded(settledStream))
        .isTrue();
    assertThat(settledStream.consumed())
        .isOne();
  }

  @Test
  void saysCloseWithoutReadingTheRequestOnaConnectionJettyNoLongerKeeps() {
    SentStream wrapped = new SentStream();

    new ClientStream(wrapped, exchange, () -> false, () -> {})
        .send(GET, response(400, 0), true, null, Callback.NOOP);

    assertThat(wrapped.heads())
        .singleElement()
        .satisfies(head -> assertThat(head.getHttpFields()
            .get(HttpHeader.CONNECTION))
            .isEqualTo("close"));
    assertThat(wrapped.consumed())
        .isZero();
  }

  @Test
  void leavesaTunnelsHeadAndAnInterimHeadAsTheyAreWritten() {
    SentStream wrapped = new SentStream(CUT);
    MetaData.Request connect = new MetaData.Request("CONNECT", HttpURI.from("a.example:443"), HttpVersion.HTTP_1_1, HttpFields.EMPTY);

    new ClientStream(wrapped, exchange, () -> true, () -> {})
        .send(GET, response(100, -1), false, null, Callback.NOOP);
    new ClientStream(wrapped, exchangeAt(2), () -> true, () -> {})
        .send(connect, response(200, 0), false, null, Callback.NOOP);
    new ClientStream(wrapped, exchangeAt(3), () -> true, () -> {})
        .send(GET, response(101, 0), false, null, Callback.NOOP);

    assertThat(wrapped.heads())
        .hasSize(3)
        .allSatisfy(head -> assertThat(head.getHttpFields()
            .contains(HttpHeader.CONNECTION))
            .isFalse());
  }

  @Test
  void takesNoInterimResponseForTheHead() {
    ClientStream stream = new ClientStream(new SentStream(), exchange, () -> true, () -> {});
    exchange.refused(SUBJECT, "403 no");
    stream.send(GET, response(100, -1), false, null, Callback.NOOP);
    stream.failed(new IllegalStateException("ended"));

    assertThat(lines)
        .containsExactly(SUBJECT + GONE);
  }

  @Test
  void endsTheExchangeWhenItsStreamSucceedsOrFails() {
    ClientExchange failing = exchangeAt(2);
    new ClientStream(new SentStream(), exchange, () -> true, () -> {})
        .succeeded();
    new ClientStream(new SentStream(), failing, () -> true, () -> {})
        .failed(new IllegalStateException("ended"));

    assertThat(lines)
        .containsExactly(SUBJECT + GONE, "HTTP GET http://b.example/" + GONE);
  }

  @Test
  void runsTheAnswerHookWhenTheStreamItWrapsThrowsAsItSucceedsOrFails() {
    IllegalStateException thrownByJetty = new IllegalStateException("the wrapped stream threw");
    AtomicInteger hooks = new AtomicInteger();
    HttpStream throwing = new HttpStream.Wrapper(new SentStream()) {
      @Override
      public void succeeded() {
        throw thrownByJetty;
      }

      @Override
      public void failed(Throwable failure) {
        throw thrownByJetty;
      }
    };
    ClientStream succeeding = new ClientStream(throwing, exchange, () -> true, hooks::incrementAndGet);
    ClientStream failing = new ClientStream(throwing, exchangeAt(2), () -> true, hooks::incrementAndGet);

    assertThat(List.of(catchThrowable(succeeding::succeeded), catchThrowable(() -> failing.failed(CUT))))
        .containsOnly(thrownByJetty);
    assertThat(hooks)
        .hasValue(2);
  }

  @Test
  void forgetsAnExchangeOnceItsLineIsWritten() {
    exchange.ended();

    assertThat(exchangeLines.unsettledCount())
        .isZero();
  }

  @Test
  void countsAnExchangeUnsettledUntilItsLineIsWritten() {
    AtomicReference<ExchangeLines> counted = new AtomicReference<>();
    List<Integer> unsettledAtWrite = new CopyOnWriteArrayList<>();
    ExchangeLines countingLines = new ExchangeLines(line -> unsettledAtWrite.add(counted.get()
        .unsettledCount()), closing::get);
    counted.set(countingLines);
    ClientExchange ending = new ClientExchange(1, writes, countingLines, SUBJECT, Optional.empty());
    ClientExchange unanswered = new ClientExchange(2, writes, countingLines, REFUSED, Optional.empty());
    countingLines.opened(ending);
    countingLines.opened(unanswered);

    ending.ended();
    unanswered.unanswered(REFUSED, "no answer");

    assertThat(unsettledAtWrite)
        .containsExactly(2, 1);
  }

  @Test
  void tracksNoWriteOnceTheExchangeEnded() {
    exchange.sending(response(200, 0));
    exchange.ended();

    assertThat(writes.tracked(Callback.NOOP, buffer(HEAD_BYTES)))
        .isSameAs(Callback.NOOP);
  }

  @Test
  void waitsForTheAnswerJettyWritesAfteraHeadItsGeneratorRefusedBeforeAnyByteReachedTheSocket() {
    exchange.sending(response(200, 2));
    exchange.notSent(true, CUT);
    exchange.failedAfterHead(SUBJECT, "the response failed after its head");
    exchange.answersAgain();
    exchange.refused(SUBJECT, "500 Response Header Fields Too Large");

    assertThat(lines)
        .isEmpty();

    exchange.sending(response(500, 5));
    whole(buffer(HEAD_BYTES), buffer(5));
    exchange.sent(true);

    assertThat(lines)
        .containsExactly(SUBJECT + " refused=500 Response Header Fields Too Large");
  }

  @Test
  void keepsaClaimWhenNoHeadWasRefusedBeforeJettyWritesItsPage() {
    exchange.refused(SUBJECT, "502 connection refused");
    exchange.answersAgain();
    exchange.sending(response(502, 5));
    whole(buffer(HEAD_BYTES), buffer(5));
    exchange.sent(true);

    assertThat(lines)
        .containsExactly(SUBJECT + " refused=502 connection refused");
  }

  @Test
  void saysNoAnswerForaPageJettyWritesAfteraHeadPartOfWhichReachedTheSocket() {
    exchange.sending(response(200, 2));
    ByteBuffer head = buffer(HEAD_BYTES);
    Callback write = writes.tracked(Callback.NOOP, head);
    head.position(1);
    write.failed(new IllegalStateException("cut"));
    exchange.notSent(true, CUT);
    exchange.answersAgain();
    exchange.refused(SUBJECT, "500 Response Header Fields Too Large");

    assertThat(lines)
        .containsExactly(SUBJECT + GONE);
  }

  @Test
  void writesNoLineForaWholeAnswerWhoseHeadWasInFlightWhenTheCloseEndedItsExchange() {
    closing.set(OptionalLong.of(EventOrder.next()));
    exchange.sending(response(200, 0));
    ByteBuffer head = buffer(HEAD_BYTES);
    Callback write = writes.tracked(Callback.NOOP, head);
    exchangeLines.endEveryUnsettled();

    assertThat(lines)
        .isEmpty();

    consumed(write, head);
    exchange.sent(true);

    assertThat(lines)
        .isEmpty();
  }

  @Test
  void namesTheCloseForAnAnswerWhoseHeadInFlightTheCloseCut() {
    closing.set(OptionalLong.of(EventOrder.next()));
    exchange.sending(response(200, 0));
    Callback write = writes.tracked(Callback.NOOP, buffer(HEAD_BYTES));
    exchangeLines.endEveryUnsettled();
    write.failed(new IllegalStateException("closed"));
    exchange.notSent(true, CUT);

    assertThat(lines)
        .containsExactly(SUBJECT + CLOSED);
  }

  @Test
  void namesTheCloseThatWasNumberedFirstThoughItsNumberIsPublishedAfterTheEndWasNumbered() throws Exception {
    Utf8HostEndPoint connection = WrappedEndPoints.over(new ByteArrayEndPoint());
    AtomicReference<ClientExchange> ending = new AtomicReference<>();
    AtomicReference<Thread> settled = new AtomicReference<>();
    List<String> words = new CopyOnWriteArrayList<>();
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.empty(), "order", () -> {
      final long closeNumber = EventOrder.next();
      connection.close(null);
      Thread settling = Thread.ofPlatform()
          .start(() -> words.add(ending.get()
              .unwritten()));
      settled.set(settling);
      while (settling.getState() != Thread.State.BLOCKED && settling.getState() != Thread.State.TERMINATED) {
        Thread.onSpinWait();
      }
      return closeNumber;
    });
    ExchangeLines ordered = new ExchangeLines(lines::add, decisions::closedAt);
    ending.set(new ClientExchange(1, connection.writes(), ordered, REFUSED, Optional.empty()));

    decisions.close();
    assertThat(settled.get())
        .isNotNull();
    settled.get()
        .join();
    words.add(ending.get()
        .unwritten());

    assertThat(words)
        .containsExactly("the sandbox proxy closed", "the sandbox proxy closed");
  }

  private void settle(ClientExchange unwritten, Callback page, boolean sweptFirst) {
    if (sweptFirst) {
      exchangeLines.endEveryUnsettled();
    }
    page.failed(new IllegalStateException("closed"));
    unwritten.notSent(true, CUT);
  }

  private ClientExchange exchangeAt(long number) {
    ClientExchange opened = new ClientExchange(number, writes, exchangeLines, number == 1 ? SUBJECT : "HTTP GET http://b.example/", Optional.empty());
    exchangeLines.opened(opened);
    return opened;
  }

  private static MetaData.Response response(int status, long contentLength) {
    return new MetaData.Response(status, null, HttpVersion.HTTP_1_1, HttpFields.EMPTY, contentLength);
  }

  private static ByteBuffer buffer(int bytes) {
    return ByteBuffer.wrap(new byte[bytes]);
  }

  private void whole(ByteBuffer... buffers) {
    consumed(writes.tracked(Callback.NOOP, buffers), buffers);
  }

  private static void consumed(Callback write, ByteBuffer... buffers) {
    for (ByteBuffer buffer : buffers) {
      buffer.position(buffer.limit());
    }
    write.succeeded();
  }
}
