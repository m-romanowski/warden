package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.client.transport.HttpRequest;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.io.Content;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(30)
class UntypedRequestContentTest {

  private static final IOException UPSTREAM_RESET = new IOException("upstream reset");
  private static final IOException BROKEN_PIPE = new IOException("broken pipe");
  private static final HttpClient CLIENT = new HttpClient();

  @Test
  void bindsOneUploadToItsExchangeAndRefusesaSecond() {
    ClientExchange exchange = exchange();
    UntypedRequestContent.forward(CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody()), exchange);

    Throwable second = catchThrowable(() -> UntypedRequestContent.forward(CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody()), exchange));

    assertThat(second)
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void leavesAnExchangeWhoseRequestHasNoBodyWithNoUpload() {
    ClientExchange exchange = exchange();

    UntypedRequestContent.forward(CLIENT.newRequest("http://a.example/"), exchange);

    assertThat(exchange.upload())
        .isEmpty();
  }

  @Test
  void countsAnUploadAsSentOnlyOnceJettysClientReportsItsRequestSent() {
    HttpRequest request = (HttpRequest) CLIENT.newRequest("http://a.example/")
        .body(new RecordingRequestBody());
    ClientExchange exchange = exchange();
    UntypedRequestContent.forward(request, exchange);
    UntypedRequestContent upload = exchange.upload()
        .orElseThrow();
    final boolean before = upload.sent();

    request.notifySuccess();

    assertThat(before)
        .isFalse();
    assertThat(upload.sent())
        .isTrue();
  }

  private static ClientExchange exchange() {
    return new ClientExchange(
        1, new ClientWrites(new Utf8HostRequestStream(8192, HttpCompliance.RFC9110), () -> {}), new ExchangeLines(line -> {
        }, OptionalLong::empty), "subject", Optional.empty()
    );
  }

  private static UntypedRequestContent forwarded(Request.Content body) {
    ClientExchange exchange = exchange();
    UntypedRequestContent.forward(CLIENT.newRequest("http://a.example/")
        .body(body), exchange);
    return exchange.upload()
        .orElseThrow();
  }

  @Test
  void servesItsFailureAsTheLastChunk() {
    UntypedRequestContent content = forwarded(new RecordingRequestBody());

    content.fail(UPSTREAM_RESET);

    assertThat(content.read()
        .isLast())
        .isTrue();
  }

  @Test
  void failsTheClientsRequestOnceWhateverFailsAfter() {
    RecordingRequestBody body = new RecordingRequestBody();
    UntypedRequestContent content = forwarded(body);

    content.fail(UPSTREAM_RESET);
    content.fail(BROKEN_PIPE, true);
    content.fail(UPSTREAM_RESET);

    assertThat(body.failures)
        .containsExactly(UPSTREAM_RESET);
  }

  @Test
  void servesItsFailureToEveryLaterReadAndDemandWithoutTouchingTheClientsRequest() {
    RecordingRequestBody body = new RecordingRequestBody();
    UntypedRequestContent content = forwarded(body);
    AtomicInteger demanded = new AtomicInteger();

    content.fail(UPSTREAM_RESET);
    Content.Chunk first = content.read();
    Content.Chunk second = content.read();
    content.demand(demanded::incrementAndGet);

    assertThat(List.of(first.getFailure(), second.getFailure()))
        .containsExactly(UPSTREAM_RESET, UPSTREAM_RESET);
    assertThat(body.reads.get())
        .isZero();
    assertThat(body.demands.get())
        .isZero();
    assertThat(demanded.get())
        .isEqualTo(1);
  }

  @Test
  void neverReadsTheClientsRequestWhileItIsBeingFailed() throws Exception {
    CountDownLatch inside = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    RecordingRequestBody body = new RecordingRequestBody() {
      @Override
      public void fail(Throwable failure, boolean last) {
        inside.countDown();
        awaitReleased(release);
        super.fail(failure, last);
      }
    };
    UntypedRequestContent content = forwarded(body);
    Thread failing = Thread.ofPlatform()
        .start(() -> content.fail(UPSTREAM_RESET));
    inside.await();
    AtomicReference<Content.Chunk> read = new AtomicReference<>();
    Thread reader = Thread.ofPlatform()
        .start(() -> read.set(content.read()));
    final Thread.State whileFailing = settledState(reader);
    release.countDown();
    failing.join();
    reader.join();

    assertThat(whileFailing)
        .isEqualTo(Thread.State.BLOCKED);
    assertThat(read.get()
        .getFailure())
        .isSameAs(UPSTREAM_RESET);
    assertThat(body.reads.get())
        .isZero();
  }

  @Test
  void neverFailsTheClientsRequestWhileaReadOfItIsUnderway() throws Exception {
    CountDownLatch inside = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    RecordingRequestBody body = new RecordingRequestBody() {
      @Override
      public Content.Chunk read() {
        inside.countDown();
        awaitReleased(release);
        return super.read();
      }
    };
    UntypedRequestContent content = forwarded(body);
    Thread reader = Thread.ofPlatform()
        .start(content::read);
    inside.await();
    Thread failing = Thread.ofPlatform()
        .start(() -> content.fail(UPSTREAM_RESET));
    final Thread.State whileReading = settledState(failing);
    final int failuresWhileReading = body.failures.size();
    release.countDown();
    reader.join();
    failing.join();

    assertThat(whileReading)
        .isEqualTo(Thread.State.BLOCKED);
    assertThat(failuresWhileReading)
        .isZero();
    assertThat(body.failures)
        .containsExactly(UPSTREAM_RESET);
  }

  private static Thread.State settledState(Thread thread) {
    while (thread.getState() != Thread.State.BLOCKED && thread.getState() != Thread.State.TERMINATED) {
      Thread.onSpinWait();
    }
    return thread.getState();
  }

  @Test
  void namesOnlyaFailureReadFromTheClientsRequestAsTheClients() {
    RecordingRequestBody body = new RecordingRequestBody();
    UntypedRequestContent content = forwarded(body);

    content.fail(UPSTREAM_RESET);
    content.read();

    assertThat(content.readFailure())
        .isEmpty();
  }

  private static void awaitReleased(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException("interrupted while the client's request was being failed", interrupted);
    }
  }
}
