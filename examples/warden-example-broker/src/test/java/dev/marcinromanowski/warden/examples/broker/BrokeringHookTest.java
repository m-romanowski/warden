package dev.marcinromanowski.warden.examples.broker;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeringHookTest {

  private static final String PLACEHOLDER = "FAKE-DECOY-NOT-REAL-placeholder";
  private static final String CREDENTIAL = "FAKE-DECOY-NOT-REAL-credential";
  private static final String STREAM_HEAD = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  private static final Duration LIMIT = Duration.ofSeconds(10);

  private final HttpClient client = HttpClient.newBuilder()
      .version(HttpClient.Version.HTTP_1_1)
      .build();
  private final CompletableFuture<String> renewal = new CompletableFuture<>();
  private final AtomicInteger renewals = new AtomicInteger();
  private final StreamReader reader = new StreamReader();
  private ScriptedService service;

  @BeforeEach
  void start() throws Exception {
    service = ScriptedService.start();
  }

  @AfterEach
  void close() throws Exception {
    service.close();
    client.close();
  }

  @Test
  void refusesAnotherKeyBeforeAnyRenewal() {
    BrokeredResponse answer = answer(Map.of("Authorization", List.of("Bearer another")));
    answer.body()
        .subscribe(reader);

    assertThat(answer.status())
        .isEqualTo(403);
    assertThat(reader.ending())
        .succeedsWithin(LIMIT)
        .isEqualTo("complete");
    assertThat(renewals)
        .hasValue(0);
  }

  @Test
  void answersBeforeTheRenewalEndedAndPassesTheEventsOn() throws Exception {
    BrokeredResponse answer = answer(Map.of("Authorization", List.of("Bearer " + PLACEHOLDER)));
    answer.body()
        .subscribe(reader);
    awaitThat(() -> renewals.get() == 1);
    renewal.complete(CREDENTIAL);
    service.acceptAndReadTheHead();
    service.write(STREAM_HEAD + "8\r\ndata: 1\n\r\n0\r\n\r\n");

    assertThat(answer.status())
        .isEqualTo(200);
    assertThat(answer.lineInSilence())
        .contains(": waiting\n");
    assertThat(reader.ending())
        .succeedsWithin(LIMIT)
        .isEqualTo("complete");
    assertThat(reader.read())
        .isEqualTo("data: 1\n");
  }

  @Test
  void tellsaFailedRenewalInItsOwnWords() {
    renewal.completeExceptionally(new IllegalStateException("their own text"));
    BrokeredResponse answer = answer(Map.of("Authorization", List.of("Bearer " + PLACEHOLDER)));
    answer.body()
        .subscribe(reader);

    assertThat(reader.ending())
        .succeedsWithin(LIMIT)
        .isEqualTo("complete");
    assertThat(reader.read())
        .isEqualTo("event: error\ndata: the credential could not be renewed\n\n");
  }

  @Test
  void passesaBrokenStreamOnAsaFailure() throws Exception {
    relay();
    service.acceptAndReadTheHead();
    service.write(STREAM_HEAD + "8\r\ndata: 1\n\r\n");
    awaitThat(() -> reader.read()
        .contains("data: 1\n"));
    service.hangUp();

    assertThat(reader.ending())
        .succeedsWithin(LIMIT)
        .isEqualTo("failed");
  }

  @Test
  void tellsaRefusalInItsOwnWords() throws Exception {
    relay();
    service.acceptAndReadTheHead();
    service.write("HTTP/1.1 429 Slow down\r\nContent-Length: 14\r\n\r\ntheir own text");

    assertThat(reader.ending())
        .succeedsWithin(LIMIT)
        .isEqualTo("complete");
    assertThat(reader.read())
        .endsWith("event: error\ndata: the service refused the request with 429\n\n")
        .doesNotContain("their own text");
  }

  @Test
  void tellsAnUnreachableServiceInItsOwnWords() throws Exception {
    service.close();
    relay();

    assertThat(reader.ending())
        .succeedsWithin(LIMIT)
        .isEqualTo("complete");
    assertThat(reader.read())
        .isEqualTo("event: error\ndata: the service could not be reached\n\n");
  }

  @Test
  void cancelEndsTheSentRequest() throws Exception {
    relay();
    service.acceptAndReadTheHead();
    reader.cancel();

    assertThat(service.endedByItsClient())
        .isTrue();
  }

  @Test
  void cancelLeavesTheSharedRenewalRunning() throws Exception {
    BrokeredResponse answer = answer(Map.of("Authorization", List.of("Bearer " + PLACEHOLDER)));
    answer.body()
        .subscribe(reader);
    awaitThat(() -> renewals.get() == 1);
    reader.cancel();
    final boolean renewalRanOn = !renewal.isDone();
    renewal.complete(CREDENTIAL);

    assertThat(renewalRanOn)
        .isTrue();
    assertThat(reader.ending())
        .isNotDone();
  }

  @Test
  void forwardsTheAllowedFieldsAndTheCredentialOnly() throws Exception {
    BrokeredResponse answer = answer(Map.of("Authorization", List.of("Bearer " + PLACEHOLDER), "Accept", List.of("text/event-stream"),
        "X-HTTP-Method-Override", List.of("DELETE"), "Accept-Encoding", List.of("gzip")));
    renewal.complete(CREDENTIAL);
    answer.body()
        .subscribe(reader);

    assertThat(service.acceptAndReadTheHead()
        .toLowerCase(Locale.ROOT))
        .startsWith("post /base/v1/events http/1.1")
        .contains("authorization: bearer " + CREDENTIAL.toLowerCase(Locale.ROOT), "accept: text/event-stream")
        .doesNotContain(PLACEHOLDER.toLowerCase(Locale.ROOT), "x-http-method-override", "accept-encoding");
  }

  private void relay() {
    renewal.complete(CREDENTIAL);
    BrokeredResponse answer = answer(Map.of("Authorization", List.of("Bearer " + PLACEHOLDER)));
    answer.body()
        .subscribe(reader);
  }

  private BrokeredResponse answer(Map<String, List<String>> fields) {
    SharedCredential credential = new SharedCredential(() -> {
      renewals.incrementAndGet();
      return renewal;
    });
    BrokeringHook hook = new BrokeringHook(PLACEHOLDER, URI.create(service.uri() + "/base"), client, credential, Duration.ofSeconds(1));
    HttpHeaders headers = HttpHeaders.of(fields, (name, value) -> true);
    return hook.handle(BrokeredRequest.of("POST", "/v1/events", Optional.empty(), headers, OptionalLong.of(0),
        HttpRequest.BodyPublishers.noBody()))
        .join();
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(LIMIT.toSeconds());
    while (!reached.getAsBoolean() && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
  }
}
