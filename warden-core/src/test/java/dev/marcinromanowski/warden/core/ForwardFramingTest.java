package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ForwardFramingTest {

  private static final String CHUNKED = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n";
  private static final String LONG = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst";
  private static final String UNTIL_CLOSED = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nfirst";
  private static final String OLD = "HTTP/1.0 200 OK\r\n\r\nfirst";
  private static final String BROKEN = "[broken]";

  private ChunkedUpstream upstream;
  private BrokeredChain chain;

  @BeforeEach
  void start() throws Exception {
    upstream = ChunkedUpstream.start();
    chain = BrokeredChain.start(BrokeredChainSettings.of(List.of())
        .withRules(List.of(NetworkRule.allowHost("upstream.example", "the upstream of the row")))
        .withSockets());
  }

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    chain.close();
    upstream.close();
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void wholeDownloadDiffersFromaBrokenOneForaClientThatCloses(boolean whole) throws Exception {
    String received;
    try (StreamClient client = StreamClient.sending(chain, get("HTTP/1.1", "Connection: close\r\n"))) {
      upstream.acceptAndWrite(CHUNKED);
      received = client.readUntil("first");
      if (whole) {
        upstream.end();
      } else {
        upstream.hangUp();
      }
      received += client.rest();
    }

    assertThat(received)
        .contains("Transfer-Encoding: chunked\r\n")
        .doesNotEndWith(StreamClient.UNENDED);
    assertThat(received.endsWith(StreamClient.LAST_CHUNK))
        .isEqualTo(whole);
  }

  @ParameterizedTest
  @CsvSource({
      "that closes, chunked, true", "that closes, chunked, false", "that keeps alive, chunked, true", "that keeps alive, chunked, false",
      "that closes, long, true", "that closes, long, false", "that keeps alive, long, true", "that keeps alive, long, false"
  })
  void realClientReadsaWholeDownloadAndFailsOnaBrokenOne(String client, String framing, boolean whole) throws Exception {
    boolean chunked = framing.equals("chunked");
    CompletableFuture<String> reading = CompletableFuture.supplyAsync(() -> client.equals("that closes") ? closingClient()
        : persistentClient());
    upstream.acceptAndWrite(chunked ? CHUNKED : LONG);
    if (whole) {
      upstream.write(chunked ? StreamClient.LAST_CHUNK : "again");
    } else {
      upstream.hangUp();
    }

    assertThat(reading.get(10, TimeUnit.SECONDS))
        .isEqualTo(!whole ? BROKEN : chunked ? "first" : "firstagain");
  }

  @ParameterizedTest
  @CsvSource({"1.1, false", "1.1, true", "1.0, false", "1.0, true"})
  void answerThatEndsWithItsConnectionReadsWholeAfteraCleanCloseAndAfteraReset(String version, boolean reset) throws Exception {
    String received;
    try (StreamClient client = StreamClient.sending(chain, get("HTTP/1.1", "Connection: close\r\n"))) {
      upstream.acceptAndWrite(version.equals("1.1") ? UNTIL_CLOSED : OLD);
      received = client.readUntil("first");
      if (reset) {
        upstream.reset();
      } else {
        upstream.hangUp();
      }
      received += client.rest();
    }

    assertThat(received)
        .endsWith(StreamClient.LAST_CHUNK);
  }

  @ParameterizedTest
  @CsvSource({"HEAD, 200 OK", "GET, 204 No Content", "GET, 304 Not Modified"})
  void answerWithoutaBodyNamesNoTransferEncoding(String method, String status) throws Exception {
    String received;
    try (StreamClient client = StreamClient.sending(chain, get("HTTP/1.1", "Connection: close\r\n")
        .replaceFirst("GET", method))) {
      upstream.acceptAndWrite("HTTP/1.1 " + status + "\r\nX-Upstream: yes\r\n\r\n");
      received = client.rest();
    }

    assertThat(received)
        .startsWith("HTTP/1.1 " + status.substring(0, 3) + " ")
        .contains("X-Upstream: yes\r\n")
        .endsWith("\r\n\r\n")
        .doesNotContain("Transfer-Encoding");
  }

  @Test
  void answerToaTunnelNamesNoTransferEncoding() throws Exception {
    String target = "upstream.example:" + upstream.port();

    String received;
    try (StreamClient client = StreamClient.sending(chain, "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")) {
      received = client.readUntil("\r\n\r\n");
    }

    assertThat(received)
        .startsWith("HTTP/1.1 200 ")
        .doesNotContain("Transfer-Encoding");
  }

  @Test
  void clientOfTheOldVersionGetsTheBareBody() throws Exception {
    String received;
    try (StreamClient client = StreamClient.sending(chain, get("HTTP/1.0", ""))) {
      upstream.acceptAndWrite(CHUNKED + StreamClient.LAST_CHUNK);
      received = client.rest();
    }

    assertThat(received)
        .endsWith("\r\n\r\nfirst")
        .doesNotContain("Transfer-Encoding");
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "X-Checksum: 1\r\n"})
  void upstreamsOwnChunksAndTrailersAreFramedOnce(String trailer) throws Exception {
    String received;
    try (StreamClient client = StreamClient.sending(chain, get("HTTP/1.1", "Connection: close\r\n"))) {
      upstream.acceptAndWrite(CHUNKED + "0\r\n" + trailer + "\r\n");
      received = client.rest();
    }

    assertThat(received)
        .containsOnlyOnce("Transfer-Encoding: chunked\r\n")
        .containsOnlyOnce(StreamClient.LAST_CHUNK)
        .endsWith("5\r\nfirst\r\n" + StreamClient.LAST_CHUNK);
  }

  @Test
  void downloadWithaLengthKeepsItsLength() throws Exception {
    String received;
    try (StreamClient client = StreamClient.sending(chain, get("HTTP/1.1", "Connection: close\r\n"))) {
      upstream.acceptAndWrite(LONG + "again");
      received = client.rest();
    }

    assertThat(received)
        .contains("Content-Length: 10\r\n")
        .endsWith("firstagain")
        .doesNotContain("Transfer-Encoding");
  }

  private String get(String version, String fields) {
    String target = "upstream.example:" + upstream.port();
    return "GET http://" + target + "/x " + version + "\r\nHost: " + target + "\r\n" + fields + "\r\n";
  }

  private URI address() {
    return URI.create("http://upstream.example:" + upstream.port() + "/x");
  }

  private InetSocketAddress proxy() {
    return new InetSocketAddress(InetAddress.getLoopbackAddress(), chain.port());
  }

  private String closingClient() {
    try {
      URL address = address()
          .toURL();
      HttpURLConnection connection = (HttpURLConnection) address.openConnection(new Proxy(Proxy.Type.HTTP, proxy()));
      connection.setRequestProperty("Connection", "close");
      return new String(connection.getInputStream()
          .readAllBytes(), StandardCharsets.US_ASCII);
    } catch (IOException broken) {
      return BROKEN;
    }
  }

  private String persistentClient() {
    HttpRequest request = HttpRequest.newBuilder(address())
        .build();
    try (HttpClient client = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .proxy(ProxySelector.of(proxy()))
        .build()) {
      return client.send(request, HttpResponse.BodyHandlers.ofString())
          .body();
    } catch (IOException broken) {
      return BROKEN;
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      return "interrupted";
    }
  }
}
