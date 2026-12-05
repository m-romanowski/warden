package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.HttpURI;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class SentTargetTest {

  private static final int MAXIMUM_HEAD = 8192;

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "CONNECT | [2001:db8::8]:9871 | 2001:db8::8:9871 | true",
      "CONNECT | [2001:db8::8]:9871 | 2001:db8::8:443 | false",
      "CONNECT | [2001:db8::8]:9871 | 2001:db8::9:9871 | false",
      "CONNECT | [2001:db8::8]:9871 | 2001:DB8::8:9871 | false",
      "CONNECT | [2001:DB8::8]:9871 | 2001:db8::8:9871 | false",
      "CONNECT | [2001:db8::8]:9871 | [2001:db8::8]:9871 | false",
      "CONNECT | a.example:443 | a.example:443 | false",
      "CONNECT | [2001:db8::8 | 2001:db8::8 | false",
      "CONNECT | a]b.example:443 | b.example:443 | false",
      "CONNECT | 2001:db8::8:9871 | 2001:db8::8:9871 | false",
      "GET | [2001:db8::8]:9871 | 2001:db8::8:9871 | false",
      "GET | http://[2001:db8::8]:9871/ | 2001:db8::8:9871 | false"
  })
  void readsaHostAsTheTunnelTargetOnlyWhenItIsThatTargetWithItsBracketsRemovedByteForByte(
      String method,
      String target,
      String host,
      boolean same
  ) {
    assertThat(new SentTarget(method, target).namesItselfWithoutBrackets(host))
        .isEqualTo(same);
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "'GET /x HTTP/1.1' | /x",
      "'GET  /x HTTP/1.1' | /x",
      "'GET   /x   HTTP/1.1' | /x",
      "'GET /x  HTTP/1.1' | /x",
      "'GET * HTTP/1.0' | *",
      "'GET  * HTTP/1.0' | *",
      "'OPTIONS * HTTP/1.1' | *",
      "'GET http://a.example/x HTTP/1.1' | http://a.example/x",
      "'GET  http://a.example HTTP/1.1' | http://a.example",
      "'GET http://a.example?q=/x HTTP/1.1' | http://a.example?q=/x",
      "'GET http:/x HTTP/1.1' | http:/x",
      "'GET http:// HTTP/1.1' | http://",
      "'GET //a.example/x HTTP/1.1' | //a.example/x",
      "'CONNECT a.example:443 HTTP/1.1' | a.example:443",
      "'CONNECT 2001:db8::8:443 HTTP/1.1' | 2001:db8::8:443",
      "'GET  HTTP/1.1' | ",
      "'GET /x' | ",
      "'GET' | "
  })
  void readsTheTargetJettysOwnParserReadsWhateverSpacesItAcceptsAroundIt(String requestLine, String target) {
    byte[] head = (requestLine + "\r\nHost: b.example\r\n\r\n")
        .getBytes(StandardCharsets.US_ASCII);

    assertThat(SentTarget.of(head, MAXIMUM_HEAD, HttpCompliance.RFC9110)
        .map(SentTarget::target))
        .isEqualTo(Optional.ofNullable(target));
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "GET /x HTTP/1.1 | ",
      "GET /x HTTP/1.1{crlf} | /x",
      "GET http://a.example HTTP/1.1{crlf}Host: a.ex | http://a.example",
      "'GET ' | "
  })
  void readsaTargetOnceItsRequestLineEndedThoughTheHeadDidNot(String head, String target) {
    byte[] bytes = head.replace("{crlf}", "\r\n")
        .getBytes(StandardCharsets.US_ASCII);

    assertThat(SentTarget.of(bytes, MAXIMUM_HEAD, HttpCompliance.RFC9110)
        .map(SentTarget::target))
        .isEqualTo(Optional.ofNullable(target));
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "GET{crlf}X: http://a.example/x y | ",
      "GET http://a.example{crlf}X:y/z w | "
  })
  void readsTheTargetFromTheRequestLineAloneAndNeverFromaLaterLine(String head, String target) {
    byte[] bytes = (head.replace("{crlf}", "\r\n") + "\r\n\r\n")
        .getBytes(StandardCharsets.US_ASCII);

    assertThat(SentTarget.of(bytes, MAXIMUM_HEAD, HttpCompliance.RFC9110)
        .map(SentTarget::target))
        .isEqualTo(Optional.ofNullable(target));
  }

  @ParameterizedTest(name = "{0} with a Host {1}")
  @CsvSource(delimiter = '|', value = {
      "/x | false | /x",
      "* | false | *",
      "http:/x | false | http:/x",
      "//a.example/x | false | //a.example/x",
      "x | false | x",
      "http://a.example | false | http://a.example",
      "http://a.example/x?q | false | http://a.example/x",
      "http:// | false | http://",
      "/x | true | http://h.example/x",
      "* | true | *",
      "http:/x | true | http://h.example/x",
      "x | true | x",
      "http://a.example | true | http://a.example"
  })
  void dropsFromTheTargetOnlyWhatJettyFilledInAndItsQuery(String target, boolean hostSent, String named) {
    byte[] head = ("GET " + target + " HTTP/1.1\r\n\r\n")
        .getBytes(StandardCharsets.US_ASCII);
    HttpURI jettys = HttpURI.build("http://h.example/ignored");

    assertThat(SentTarget.of(head, MAXIMUM_HEAD, HttpCompliance.RFC9110)
        .flatMap(sent -> sent.named(jettys, hostSent)))
        .contains(named);
  }
}
