package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredFramingTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final URI RESPONSES = URI.create("http://" + SENTINEL + "/v1/responses");
  private static final String LAST_CHUNK = "0\r\n\r\n";
  private static final String BROKEN = "[broken]";

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();
  private final PushedBody body = new PushedBody();

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @ParameterizedTest
  @CsvSource({
      "the client closes, whole", "the client closes, broken",
      "the upload is unread, whole", "the upload is unread, broken"
  })
  void wholeAnswerDiffersFromaBrokenOneThoughTheConnectionClosesBehindBoth(String closing, String ending) throws Exception {
    BrokeredChain chain = chain(200);
    String fields = closing.equals("the client closes") ? "Content-Length: 0\r\nConnection: close\r\n\r\n"
        : "Content-Length: 10\r\n\r\nhello";
    pushAndEnd(ending);

    String received = exchange(chain, "POST /v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\n" + fields);

    assertThat(received)
        .contains("Connection: close\r\n", "Transfer-Encoding: chunked\r\n", "first");
    assertThat(received.endsWith(LAST_CHUNK))
        .isEqualTo(ending.equals("whole"));
  }

  @ParameterizedTest
  @CsvSource({"that closes, whole", "that closes, broken", "that keeps alive, whole", "that keeps alive, broken"})
  void realClientReadsTheWholeAnswerAndFailsOnTheBrokenOne(String client, String ending) throws Exception {
    BrokeredChain chain = chain(200);
    InetSocketAddress proxy = new InetSocketAddress(InetAddress.getLoopbackAddress(), chain.port());
    pushAndEnd(ending);

    String read = client.equals("that closes") ? closingClient(proxy) : persistentClient(proxy);

    assertThat(read)
        .isEqualTo(ending.equals("whole") ? "first" : BROKEN);
  }

  @ParameterizedTest
  @CsvSource({"HEAD, 200", "POST, 204", "POST, 304"})
  void answerWithoutaBodyNamesNoTransferEncoding(String method, int status) throws Exception {
    String received = exchange(chain(status), method + " /v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

    assertThat(received)
        .startsWith("HTTP/1.1 " + status + " ")
        .endsWith("\r\n\r\n")
        .doesNotContain("Transfer-Encoding");
  }

  @Test
  void refusalOfWardensOwnNamesItsLength() throws Exception {
    String received = exchange(chain(200), "POST /v1/other HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

    assertThat(received)
        .startsWith("HTTP/1.1 403 ")
        .contains("Content-Length: " + "path not brokered by sandbox network policy\n".length() + "\r\n")
        .doesNotContain("Transfer-Encoding");
  }

  @ParameterizedTest
  @CsvSource({"whole", "broken"})
  void clientOfTheOldVersionCannotTellaBrokenAnswer(String ending) throws Exception {
    BrokeredChain chain = chain(200);
    pushAndEnd(ending);

    String received = exchange(chain, "POST http://" + SENTINEL + "/v1/responses HTTP/1.0\r\nContent-Length: 0\r\n\r\n");

    assertThat(received)
        .endsWith("\r\n\r\nfirst")
        .doesNotContain("Transfer-Encoding");
  }

  private BrokeredChain chain(int status) throws Exception {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(status, HttpHeaders.of(Map.of(), (name, value) -> true), body)),
        BrokeredRoute.exact("POST", "/v1/responses"), BrokeredRoute.exact("HEAD", "/v1/responses"));
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withSockets());
    opened.add(chain);
    return chain;
  }

  private void pushAndEnd(String ending) {
    Thread.startVirtualThread(() -> {
      try {
        body.awaitDemand();
        body.push(bytes("first"));
        body.awaitDemand();
      } catch (InterruptedException interrupted) {
        return;
      }
      if (ending.equals("whole")) {
        body.complete();
      } else {
        body.fail(new IllegalStateException("the body failed"));
      }
    });
  }

  private static String exchange(BrokeredChain chain, String request) throws IOException {
    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, request);
      return new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
    }
  }

  private static String closingClient(InetSocketAddress proxy) throws IOException {
    HttpURLConnection connection = (HttpURLConnection) RESPONSES.toURL()
        .openConnection(new Proxy(Proxy.Type.HTTP, proxy));
    connection.setRequestMethod("POST");
    connection.setRequestProperty("Connection", "close");
    connection.setDoOutput(true);
    connection.getOutputStream()
        .write(bytes("upload"));
    try {
      return new String(connection.getInputStream()
          .readAllBytes(), StandardCharsets.US_ASCII);
    } catch (IOException broken) {
      return BROKEN;
    }
  }

  private static String persistentClient(InetSocketAddress proxy) throws InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(RESPONSES)
        .POST(HttpRequest.BodyPublishers.ofString("upload"))
        .build();
    try (HttpClient client = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .proxy(ProxySelector.of(proxy))
        .build()) {
      return client.send(request, HttpResponse.BodyHandlers.ofString())
          .body();
    } catch (IOException broken) {
      return BROKEN;
    }
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.US_ASCII);
  }
}
