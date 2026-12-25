package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.http.HttpHeaders;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredWriterTest {

  private static final long WAIT_SECONDS = 10;

  private final WrittenReader reader = new WrittenReader();

  @Test
  void writerStartsAtTheFirstRequestAndNeverAfteraCancelBeforeIt() throws Exception {
    AtomicInteger runs = new AtomicInteger();
    BrokeredResponse answer = answer(body -> runs.incrementAndGet());
    WrittenReader cancelled = new WrittenReader();
    answer.body()
        .subscribe(cancelled);
    cancelled.cancel();
    cancelled.request(1);
    answer.body()
        .subscribe(reader);
    final int runsBeforeTheRequest = runs.get();
    reader.request(1);

    assertThat(reader.ending())
        .isEqualTo("complete");
    assertThat(runsBeforeTheRequest)
        .isZero();
    assertThat(runs)
        .hasValue(1);
  }

  @Test
  void writeWaitsForDemandAndCopiesItsBytes() throws Exception {
    CountDownLatch firstWritten = new CountDownLatch(1);
    AtomicBoolean secondWritten = new AtomicBoolean();
    subscribe(body -> {
      byte[] buffer = "one".getBytes(StandardCharsets.UTF_8);
      body.write(buffer);
      buffer[0] = 'X';
      firstWritten.countDown();
      body.write(buffer, 1, 2);
      secondWritten.set(true);
    });
    reader.request(1);
    assertThat(firstWritten.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    Thread.sleep(100);
    final boolean wroteWithoutDemand = secondWritten.get();
    reader.request(1);

    assertThat(reader.ending())
        .isEqualTo("complete");
    assertThat(wroteWithoutDemand)
        .isFalse();
    assertThat(reader.batches())
        .containsExactly("one", "ne");
  }

  @Test
  void closeFlushAndAnEmptyWriteAreNoBatchAndNoEnd() throws Exception {
    subscribe(body -> {
      try (body; ByteArrayInputStream source = new ByteArrayInputStream("streamed".getBytes(StandardCharsets.UTF_8))) {
        source.transferTo(body);
        body.write(new byte[0]);
        body.flush();
      }
      body.write('!');
    });
    reader.request(5);

    assertThat(reader.ending())
        .isEqualTo("complete");
    assertThat(reader.batches())
        .containsExactly("streamed", "!");
  }

  @ParameterizedTest
  @ValueSource(strings = {"exception", "error"})
  void throwOfTheWriterEndsTheBodyAsaFailure(String thrown) throws Exception {
    subscribe(body -> {
      if (thrown.equals("error")) {
        throw new InternalError("failed");
      }
      throw new IOException("failed");
    });
    reader.request(1);

    assertThat(reader.ending())
        .isEqualTo("failed");
  }

  @Test
  void demandThatIsNotPositiveFailsTheBody() throws Exception {
    subscribe(body -> body.write('a'));
    reader.request(0);

    assertThat(reader.ending())
        .isEqualTo("failed");
  }

  @Test
  void refusedDemandInterruptsTheWriterAndIsToldBehindTheBatchUnderWay() throws Exception {
    CountDownLatch batchUnderWay = new CountDownLatch(1);
    CountDownLatch refused = new CountDownLatch(1);
    CountDownLatch interrupted = new CountDownLatch(1);
    List<String> signals = new CopyOnWriteArrayList<>();
    CompletableFuture<Flow.Subscription> subscription = new CompletableFuture<>();
    BrokeredResponse answer = answer(body -> {
      body.write('a');
      CompletableFuture<?> never = new CompletableFuture<>();
      try {
        never.get();
      } catch (InterruptedException woken) {
        interrupted.countDown();
      }
    });
    answer.body()
        .subscribe(new Flow.Subscriber<>() {
          @Override
          public void onSubscribe(Flow.Subscription given) {
            subscription.complete(given);
          }

          @Override
          public void onNext(List<ByteBuffer> batch) {
            batchUnderWay.countDown();
            awaitThroughAnInterrupt(refused);
            signals.add("batch");
          }

          @Override
          public void onError(Throwable failure) {
            signals.add("failed");
          }

          @Override
          public void onComplete() {
            signals.add("complete");
          }
        });
    Flow.Subscription given = subscription.get(WAIT_SECONDS, TimeUnit.SECONDS);
    given.request(1);
    assertThat(batchUnderWay.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    given.request(-1);
    refused.countDown();
    assertThat(interrupted.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (signals.size() < 2 && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }

    assertThat(signals)
        .containsExactly("batch", "failed");
  }

  @Test
  void cancelInterruptsTheWriterAndWaitsForItsReturn() throws Exception {
    CountDownLatch waiting = new CountDownLatch(1);
    AtomicBoolean returned = new AtomicBoolean();
    subscribe(body -> {
      CompletableFuture<?> never = new CompletableFuture<>();
      waiting.countDown();
      try {
        never.get();
      } catch (InterruptedException cancelled) {
        Thread.sleep(Duration.ofMillis(300));
        returned.set(true);
      }
    });
    reader.request(1);
    assertThat(waiting.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();

    reader.cancel();
    final boolean returnedBeforeTheCancelDid = returned.get();

    assertThat(returnedBeforeTheCancelDid)
        .isTrue();
    assertThat(reader.endedYet())
        .isFalse();
  }

  @Test
  void cancelledWriteThrowsAndSoDoesEveryLaterOne() throws Exception {
    List<String> thrown = new CopyOnWriteArrayList<>();
    CountDownLatch first = new CountDownLatch(1);
    subscribe(body -> {
      body.write('a');
      first.countDown();
      for (int attempt = 0; attempt < 2; attempt++) {
        try {
          body.write('b');
        } catch (InterruptedIOException interrupted) {
          thrown.add("interrupted " + Thread.currentThread()
              .isInterrupted());
        } catch (IOException ended) {
          thrown.add("ended");
        }
      }
    });
    reader.request(1);
    assertThat(first.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    Thread.sleep(50);

    reader.cancel();

    assertThat(thrown)
        .hasSize(2)
        .last()
        .isEqualTo("ended");
    assertThat(thrown.getFirst())
        .isIn("interrupted true", "ended");
    assertThat(reader.batches())
        .containsExactly("a");
  }

  private static void awaitThroughAnInterrupt(CountDownLatch latch) {
    boolean interrupted = false;
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException remembered) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private void subscribe(BrokeredWriter writer) {
    BrokeredResponse answer = answer(writer);
    answer.body()
        .subscribe(reader);
  }

  private static BrokeredResponse answer(BrokeredWriter writer) {
    return BrokeredResponse.writing(200, HttpHeaders.of(Map.of(), (name, value) -> true), writer);
  }
}
