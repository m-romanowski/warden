package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;
import org.eclipse.jetty.client.HttpResponseException;
import org.eclipse.jetty.http.BadMessageException;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.io.EofException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class RefusalReasonTest {

  private static final String CONNECTION_DUMP = "oejcti.HttpConnectionOverHTTP@5044805e::oeji.SocketChannelEndPoint@5e837426"
      + "[{l=/127.0.0.1:58940,r=localhost/127.0.0.1:58937,ISHUT,fill=-,flush=-,to=0/30000}]";

  @ParameterizedTest(name = "{1}")
  @MethodSource("failuresAndTheirWords")
  void namesEachFailureInWordsWhereverItSitsInTheChain(Throwable failure, String reason) {
    assertThat(RefusalReason.of(failure))
        .isEqualTo(reason);
    assertThat(RefusalReason.of(new RuntimeException(CONNECTION_DUMP, failure)))
        .isEqualTo(reason);
  }

  static Stream<Arguments> failuresAndTheirWords() {
    return Stream.of(
        Arguments.of(new ConnectException("Connection refused"), "connection refused"),
        Arguments.of(new EOFException(CONNECTION_DUMP), "closed before a response"),
        Arguments.of(new HttpResponseException("HTTP protocol violation: bad response on " + CONNECTION_DUMP, null),
            "a response it cannot read"),
        Arguments.of(new TimeoutException("Idle timeout expired: 30000/30000 ms"), "no response within the idle timeout"),
        Arguments.of(new SocketTimeoutException("Connect Timeout"), "connect timeout"),
        Arguments.of(new UnknownHostException("named.example"), "name does not resolve"),
        Arguments.of(new SandboxProxyClosedException(), "the sandbox proxy closed"),
        Arguments.of(new EofException("Early EOF"), "closed before a response"),
        Arguments.of(new IOException("Connection reset by peer"), "the connection failed")
    );
  }

  @Test
  void keepsaFixedReasonOnlyFromTheArgumentFailureJettyRaisesForIt() {
    assertThat(RefusalReason.of(new IOException("Bad port")))
        .isEqualTo("the connection failed");
    assertThat(RefusalReason.of(new IllegalArgumentException("Bad port")))
        .isEqualTo("Bad port");
  }

  @Test
  void readsJettysOwnReasonForaRequestItCannotRead() {
    assertThat(RefusalReason.of(new BadMessageException(HttpStatus.BAD_REQUEST_400, "Bad chunk char: 32")))
        .isEqualTo("Bad chunk char: 32");
  }

  @Test
  void readsaCloseWhereverItSitsInTheChain() {
    assertThat(RefusalReason.closedBeforeTheExchange(new IllegalStateException(new SandboxProxyClosedException())))
        .isTrue();
    assertThat(RefusalReason.closedBeforeTheExchange(new IllegalStateException(new EOFException())))
        .isFalse();
  }

  @Test
  void namesaFailureJettyWrapsByItsStatusAndNeverByTheMessageItWraps() {
    IllegalStateException wrapped = new IllegalStateException("X-Origin: secret " + CONNECTION_DUMP);

    assertThat(RefusalReason.of(new HttpException.RuntimeException(HttpStatus.INTERNAL_SERVER_ERROR_500, wrapped.getMessage(), wrapped)))
        .isEqualTo("Server Error");
    assertThat(RefusalReason.of((Throwable) HttpException.asHttpException(new IllegalStateException("cookie secret"))))
        .isEqualTo("Bad Request");
    assertThat(RefusalReason.of(new HttpException.RuntimeException(HttpStatus.BAD_REQUEST_400, "Bad Request", wrapped)))
        .isEqualTo("Bad Request");
    assertThat(RefusalReason.of(new HttpException.RuntimeException(HttpStatus.BAD_GATEWAY_502, null, wrapped)))
        .isEqualTo("Bad Gateway");
    HttpException.RuntimeException fixed = new HttpException.RuntimeException(
        HttpStatus.INTERNAL_SERVER_ERROR_500, "Response Header Fields Too Large"
    );
    assertThat(RefusalReason.of(fixed))
        .isEqualTo("Response Header Fields Too Large");
  }

  @Test
  void namesJettysRefusalByItsStatusWhereJettyGivesNoReason() {
    assertThat(RefusalReason.of(new BadMessageException(HttpStatus.EXPECTATION_FAILED_417)))
        .isEqualTo("Expectation Failed");
  }

  @Test
  void neverChoosesItsWordsByTextaMessageCarries() {
    assertThat(RefusalReason.of(new IOException("Connection reset by peer on preset.example/reset")))
        .isEqualTo("the connection failed");
    assertThat(RefusalReason.of(new EOFException("HTTP/1.1 200 Reset " + CONNECTION_DUMP)))
        .isEqualTo("closed before a response");
    assertThat(RefusalReason.of(new IllegalArgumentException("Bad port, says the client")))
        .isEqualTo("the exchange failed");
    assertThat(RefusalReason.of(new IllegalArgumentException()))
        .isEqualTo("the exchange failed");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("failuresNoWordsFit")
  void namesaFailureNoWordsFitByFixedWordsAndNeverByItsClassOrMessage(Throwable failure, String before, String after) {
    String name = failure.getClass()
        .getSimpleName();

    assertThat(List.of(RefusalReason.of(failure), RefusalReason.afterHead(failure), RefusalReason.upstream(failure, 502)))
        .containsExactly(before, after, "502 " + before)
        .noneMatch(words -> words.contains(name) || words.contains(CONNECTION_DUMP) || words.contains("port out of range"));
  }

  static Stream<Arguments> failuresNoWordsFit() {
    String exchange = "the exchange failed";
    String response = "the response failed after its head";
    return Stream.of(
        Arguments.of(new IllegalStateException(CONNECTION_DUMP), exchange, response),
        Arguments.of(new IllegalArgumentException("port out of range:99999"), exchange, response),
        Arguments.of(new NullPointerException(), exchange, response),
        Arguments.of(new RuntimeException(CONNECTION_DUMP, new UnsupportedOperationException()), exchange, response),
        Arguments.of(new LinkageError(CONNECTION_DUMP), exchange, response),
        Arguments.of(new IOException(CONNECTION_DUMP), "the connection failed", "the connection failed before the response ended"),
        Arguments.of(new RuntimeException(new IOException("Broken pipe")), "the connection failed",
            "the connection failed before the response ended")
    );
  }

  @Test
  void boundsJettysOwnReason() {
    assertThat(RefusalReason.of(new BadMessageException(HttpStatus.BAD_REQUEST_400, "x".repeat(500))))
        .hasSizeLessThanOrEqualTo(RefusalReason.MAXIMUM_LENGTH);
  }

  @Test
  void namesThePrivateOrLocalAddressaLookupWasRefusedFor() throws UnknownHostException {
    PrivateAddressRefusal refusal = new PrivateAddressRefusal("private.example", InetAddress.getByName("10.1.2.3"));

    assertThat(RefusalReason.upstream(new RuntimeException(refusal), HttpStatus.BAD_GATEWAY_502))
        .isEqualTo("private-or-local-address 10.1.2.3");
    assertThat(RefusalReason.upstream(new ConnectException("Connection refused"), HttpStatus.BAD_GATEWAY_502))
        .isEqualTo("502 connection refused");
  }

  @Test
  void saysTheResponseEndedEarlyOnceItsHeadReachedTheClient() {
    assertThat(RefusalReason.afterHead(new EOFException(CONNECTION_DUMP)))
        .isEqualTo("closed before the response ended");
    assertThat(RefusalReason.afterHead(new TimeoutException("Idle timeout expired: 30000/30000 ms")))
        .isEqualTo("no more of the response within the idle timeout");
  }
}
