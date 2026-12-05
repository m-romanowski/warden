package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpParser;
import org.eclipse.jetty.http.HttpVersion;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class Utf8HostRequestStreamTest {

  private static final String RAW = "GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\n\r\n";
  private static final long GENERATED_SEED = 20;
  private static final int GENERATED_FRAMINGS = 40_000;
  private static final Pattern LISTED_LOSS = Pattern.compile(
      "\r\n[0-9A-Fa-f]{16}[ \t;\r]|Content-Length: ?[0-9]{19,}\r\n", Pattern.CASE_INSENSITIVE
  );
  private static final List<String> GENERATED_CODINGS = List.of(
      "chunked", "CHUNKED", "Chunked", "gzip", "identity", "", " ", "\t", "\"chunked\"", "chunked;q=1", "chunked ;x", "x-y",
      "chunked" + (char) 0x0b, "chunked" + (char) 0xa0, "chunked\f"
  );
  private static final List<String> GENERATED_SEPARATORS = List.of(",", ", ", " ,", ",,", " , ", ",\t", "\t,");
  private static final List<String> GENERATED_LENGTHS = List.of(
      "5", "05", "000000000000000005", "0000000000000000005", "00000000000000000000000005", "9223372036854775807",
      "9223372036854775808", "5 ", " 5", "\t5", "5\t", "5" + (char) 0x0b, (char) 0x0b + "5", "5\f", "5, 5", "5,", ",5", "+5", "5 5"
  );
  private static final List<String> GENERATED_SIZES = List.of(
      "5", "05", "000000000000005", "0000000000000005", "00000000000000005", "5 ", "5\t", "5;x", "5 ;x", "5\t;x", "5;x=\"a;b\"", "5;",
      "5" + (char) 0x0b, "5\f"
  );
  private static final List<String> GENERATED_ENDS = List.of(
      "0\r\n\r\n", "0 \r\n\r\n", "0;x\r\n\r\n", "000\r\n\r\n", "0000000000000000\r\n\r\n", "0\r\nX: y\r\n\r\n", "0\r\nX:y\r\n\r\n"
  );
  private static final long QUOTED_SEED = 1919;
  private static final int QUOTED_FRAMINGS = 60_000;
  private static final int SPLIT_FRAMINGS = 2_000;
  private static final Pattern EXACTLY_LISTED_LOSS = Pattern.compile(
      "\n[0-9A-Fa-f]{16}[ \t;\r\n]|\nContent-Length:[ \t]*[0-9]{19,}[ \t]*\r?\n", Pattern.CASE_INSENSITIVE
  );
  private static final List<String> QUOTED_NAMES = List.of(
      "Transfer-Encoding", "transfer-encoding", "TRANSFER-ENCODING", "Transfer-encoding"
  );
  private static final List<String> QUOTED_SPACES = List.of("", " ", "\t", "  ", " \t");
  private static final List<String> QUOTED_CODINGS = List.of(
      "chunked", "CHUNKED", "ChUnKeD", "gzip", "identity", "\"chunked\"", "\"gzip, chunked\"", "\"a\\\"b\"", "chunked;a=b",
      "chunked;a=\"x,y\"", "gzip;q=\"1,chunked\"", "\"chunked", "chunked\"", "", "x-y", "\"\"", "chunked ;a=b", "gzip ;q=1"
  );
  private static final List<String> QUOTED_SEPARATORS = List.of(",", ", ", " ,", ",,", "\t,", ", ,", " , ");
  private static final List<String> QUOTED_LENGTHS = List.of("5", "05", "5 ", "0000000000000000005", "5,5", "");
  private static final String AFTER_THE_BODY = "GET http://after.example:81/y HTTP/1.1\r\nHost: after.example:81\r\n\r\n";
  private static final String READ = "GET http://xn--fa-hia.example/ HTTP/1.1\r\nHost: xn--fa-hia.example\r\n\r\n";

  @Test
  void releasesaHeadOnlyOnceItEndsWhateverBytesArriveAtaTime() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    byte[] raw = utf8(RAW);
    ByteArrayOutputStream released = new ByteArrayOutputStream();
    for (int index = 0; index < raw.length - 1; index++) {
      released.writeBytes(stream.accept(new byte[] {raw[index]}));
    }
    assertThat(released.size())
        .isZero();

    released.writeBytes(stream.accept(new byte[] {raw[raw.length - 1]}));

    assertThat(released.toString(StandardCharsets.ISO_8859_1))
        .isEqualTo(READ);
  }

  @Test
  void keepsWhatEachHeadsTargetCarriedOnlyUntilTheExchangeOfThatHeadOrAnyLaterOneIsSeen() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    stream.accept(utf8("GET /a HTTP/1.0\r\n\r\nGET http://b.example HTTP/1.0\r\n\r\nGET http://c.example/c HTTP/1.0\r\n\r\n"
        + "GET * HTTP/1.0\r\n\r\n"));

    assertThat(Stream.of(stream.sighted(2), stream.sighted(1), stream.sighted(2), stream.sighted(4), stream.sighted(3))
        .map(sent -> sent.map(SentTarget::target))
        .toList())
        .containsExactly(Optional.of("http://b.example"), Optional.empty(), Optional.empty(), Optional.of("*"), Optional.empty());
  }

  @ParameterizedTest
  @ValueSource(strings = {"\r\n", "\n", "\r\n\r\n"})
  void passesEmptyLinesAheadOfaHeadThroughAndReadsTheHead(String leading) {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    assertThat(released(stream, leading + RAW))
        .isEqualTo(leading + READ);
  }

  @Test
  void readsTheHeadAfterEachBodyItsFramingCounts() {
    int length = utf8(RAW).length;
    String sized = "POST http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nContent-Length: " + length + "\r\n\r\n";
    String chunked = "POST http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    String chunks = Integer.toHexString(length) + ";name=value\r\n" + RAW + "\r\n0\r\nTrailer: faß\r\n\r\n";
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    String released = released(stream, sized + RAW + chunked + chunks + RAW);

    assertThat(released)
        .isEqualTo(sized.replace("faß", "xn--fa-hia") + latin1(RAW) + chunked.replace("faß", "xn--fa-hia") + latin1(chunks)
            + READ);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "CONNECT faß.example:443 HTTP/1.1\r\nHost: faß.example:443\r\n\r\n",
      "POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
      "POST http://a.example/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
      "POST http://a.example/ HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
      "POST http://a.example/ HTTP/1.1\r\nContent-Length: -3\r\n\r\n",
      "POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
      "POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nab\r\n",
      "GET http://a.example/ HTTP/1.1 extra\r\n\r\n"
  })
  void passesEverythingAfteraHeadWhoseBodyItCannotCountThroughUnread(String head) {
    for (String following : List.of(RAW, "0\r\n\r\n" + RAW)) {
      Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
      released(stream, head);

      assertThat(released(stream, following))
          .isEqualTo(latin1(following));
    }
  }

  @Test
  void readsTheHeadAfterEveryTrailerLine() {
    String chunked = "POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nA: 1\r\nB: 2\r\n\r\n";
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    assertThat(released(stream, chunked + RAW))
        .isEqualTo(chunked + READ);
  }

  @Test
  void countsaChunkLineAgainstItsOwnLimitAndNotTheHeadLimit() {
    String chunked = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;" + "a".repeat(100) + "\r\nb\r\n0\r\n\r\n";
    Utf8HostRequestStream stream = new Utf8HostRequestStream(64, HttpCompliance.RFC9110);

    assertThat(released(stream, chunked + RAW))
        .isEqualTo(chunked + READ);
  }

  @ParameterizedTest
  @MethodSource("headsAndTheirReading")
  void readsaRawHostWhereveraHeadCarriesItAndNothingElse(String raw, String read) {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    assertThat(new String(stream.accept(utf8(raw)), StandardCharsets.UTF_8))
        .isEqualTo(read);
  }

  static Stream<Arguments> headsAndTheirReading() {
    return Stream.of(
        Arguments.of(
            "GET http://faß.example?q=1 HTTP/1.1\r\nHost:  faß.example \r\n\r\n",
            "GET http://xn--fa-hia.example?q=1 HTTP/1.1\r\nHost:  xn--fa-hia.example \r\n\r\n"
        ),
        Arguments.of(
            "GET http://faß.example#f HTTP/1.1\nHOST:faß.example:8080\n\n",
            "GET http://xn--fa-hia.example#f HTTP/1.1\nHOST:xn--fa-hia.example:8080\n\n"
        ),
        Arguments.of(
            "GET /v1 HTTP/1.1\r\nX-Host: faß.example\r\nHost: faß.example\r\n\r\n",
            "GET /v1 HTTP/1.1\r\nX-Host: faß.example\r\nHost: xn--fa-hia.example\r\n\r\n"
        ),
        Arguments.of(
            "GET /v1 HTTP/1.1\r\nHost:\tfaß.example\t\r\n\r\n",
            "GET /v1 HTTP/1.1\r\nHost:\txn--fa-hia.example\t\r\n\r\n"
        ),
        Arguments.of(
            "GET /v1 HTTP/1.1\r\nHost: faß.example:\r\n\r\n",
            "GET /v1 HTTP/1.1\r\nHost: xn--fa-hia.example:\r\n\r\n"
        ),
        Arguments.of(
            "GET http://fa%C3%9f.example/ HTTP/1.1\r\nHost: fa%c3%9F.example\r\n\r\n",
            "GET http://xn--fa-hia.example/ HTTP/1.1\r\nHost: xn--fa-hia.example\r\n\r\n"
        ),
        Arguments.of(
            "CONNECT fa%C3%9F.example:443 HTTP/1.1\r\nHost: faß.example:443\r\n\r\n",
            "CONNECT xn--fa-hia.example:443 HTTP/1.1\r\nHost: xn--fa-hia.example:443\r\n\r\n"
        ),
        Arguments.of(
            "GET http://a%2eb%C3%9F.example/ HTTP/1.1\r\nHost: a%2ebß.example\r\n\r\n",
            "GET http://a%2eb%C3%9F.example/ HTTP/1.1\r\nHost: a%2ebß.example\r\n\r\n"
        ),
        Arguments.of(
            "GET http://a%2eb.example/ HTTP/1.1\r\nHost: a%2eb.example\r\n\r\n",
            "GET http://a%2eb.example/ HTTP/1.1\r\nHost: a%2eb.example\r\n\r\n"
        ),
        Arguments.of("GET faß HTTP/1.1\r\n\r\n", "GET faß HTTP/1.1\r\n\r\n"),
        Arguments.of("faß\r\n\r\n", "faß\r\n\r\n")
    );
  }

  @Test
  void passesEverythingAfteraChunkLineLongerThanTheLimitThroughUnread() {
    String chunked = "POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;" + "a".repeat(9000);
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    released(stream, chunked);

    assertThat(released(stream, "\r\nb\r\n0\r\n\r\n" + RAW))
        .isEqualTo(latin1("\r\nb\r\n0\r\n\r\n" + RAW));
  }

  @Test
  void readsaHeadWhoseBytesBeforeItsLastLineFeedFillTheLimitAndPassesaLongerOneThroughUnread() {
    String head = "GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nX-Pad: " + "a".repeat(40) + "\r\n\r\n";
    int limit = utf8(head).length - 1;

    assertThat(released(new Utf8HostRequestStream(limit, HttpCompliance.RFC9110), head))
        .isEqualTo(head.replace("faß", "xn--fa-hia"));
    assertThat(released(new Utf8HostRequestStream(limit - 1, HttpCompliance.RFC9110), head))
        .isEqualTo(latin1(head));
  }

  @Test
  void passesaHeadLongerThanTheLimitThroughUnread() {
    String oversized = "GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nX-Long: " + "a".repeat(100) + "\r\n\r\n";
    Utf8HostRequestStream stream = new Utf8HostRequestStream(64, HttpCompliance.RFC9110);

    assertThat(released(stream, oversized + RAW))
        .isEqualTo(latin1(oversized + RAW));
  }

  @Test
  void handsBackaHeadTheConnectionEndedInsideUnread() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    String partial = "GET http://faß.example/ HTTP/1.1\r\nHost: faß";
    released(stream, partial);

    assertThat(new String(stream.end(), StandardCharsets.UTF_8))
        .isEqualTo(partial);
  }

  @Test
  void handsOnaHeadJettysParserRefusesBeforeItEndsAndReadsNothingAfterIt() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    String refused = "GET /x" + (char) 1 + " HTTP/1.1\r\nHost: a";

    String first = released(stream, refused);
    String later = released(stream, RAW);

    assertThat(List.of(first, later))
        .containsExactly(refused, latin1(RAW));
    assertThat(List.of(stream.sighted(1), stream.sighted(2)))
        .containsOnly(Optional.empty());
  }

  @Test
  void handsOnaLaterHeadJettysParserRefusesBeforeItEndsAfteraHeadThatArrivedInParts() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    released(stream, "GET http://a.example/ HTTP/1.1\r\nHost: a.ex");
    released(stream, "ample\r\n\r\n");
    String refused = "GET /x" + (char) 1;

    assertThat(released(stream, refused))
        .isEqualTo(refused);
  }

  @Test
  void handsOnaHeadWhoseHostTheLayerCannotReadOnceJettyRefusesTheBytesItWouldReceive() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    byte[] unreadable = "GET http://a.example/ HTTP/1.1\r\nHost: aÿ.example\r\nAccept: */*\r\n".getBytes(StandardCharsets.ISO_8859_1);

    assertThat(stream.accept(unreadable))
        .isEqualTo(unreadable);
  }

  @Test
  void handsJettyTheHeadAsTheLayerReadsItWhenJettysParserRefusesItBeforeItEnds() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    String refused = "GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nX: a" + (char) 1;

    assertThat(released(stream, refused))
        .isEqualTo(refused.replace("faß", "xn--fa-hia"));
  }

  @Test
  void handsOnaRequestLineThatJettyReceivesLongerThanTheLimitOnceItEnds() {
    String line = "GET http://" + String.join(".", Collections.nCopies(31, "é")) + "/" + "a".repeat(8000) + " HTTP/1.1\r\n";
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    assertThat(utf8(line).length)
        .isLessThan(8192);
    assertThat(stream.accept(utf8(line)))
        .hasSizeGreaterThan(8192)
        .isEqualTo(Utf8HostRequestHead.read(utf8(line), unreadable -> {
        }));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("headsJettyAcceptsOnceTheLayerReadsThem")
  void releasesAndSightsaHeadSplitAtAnyPointAsItDoesTheWholeHead(String name, String head) {
    HttpCompliance compliance = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration()
        .getHttpCompliance();
    byte[] wire = utf8(head);
    Utf8HostRequestStream whole = new Utf8HostRequestStream(8192, compliance);
    String wholeReleased = new String(whole.accept(wire), StandardCharsets.ISO_8859_1);
    Optional<SentTarget> wholeSighted = whole.sighted(1);
    List<Integer> differing = new ArrayList<>();
    for (int at = 1; at < wire.length; at++) {
      Utf8HostRequestStream split = new Utf8HostRequestStream(8192, compliance);
      String released = new String(split.accept(Arrays.copyOfRange(wire, 0, at)), StandardCharsets.ISO_8859_1)
          + new String(split.accept(Arrays.copyOfRange(wire, at, wire.length)), StandardCharsets.ISO_8859_1);
      if (!released.equals(wholeReleased) || !split.sighted(1)
          .equals(wholeSighted)) {
        differing.add(at);
      }
    }

    assertThat(wholeSighted)
        .isPresent();
    assertThat(differing)
        .isEmpty();
  }

  static Stream<Arguments> headsJettyAcceptsOnceTheLayerReadsThem() {
    return headsJettyAccepts()
        .entrySet()
        .stream()
        .map(head -> Arguments.of(head.getKey(), head.getValue()));
  }

  private static Map<String, String> headsJettyAccepts() {
    return new TreeMap<>(Map.of(
        "a Host field in UTF-8", "GET http://xn--fa-hia.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n",
        "a target and a Host field in UTF-8", "GET http://faß.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n",
        "an escaped target with a Host field in UTF-8",
        "GET http://fa%C3%9F.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n",
        "a target in UTF-8 alone", "GET http://faß.example/v1 HTTP/1.0\r\nConnection: close\r\n\r\n",
        "a CONNECT target in UTF-8", "CONNECT faß.example:443 HTTP/1.1\r\nHost: faß.example:443\r\n\r\n",
        "a Host field in UTF-8 with a port", "GET http://faß.example:8080/v1 HTTP/1.1\r\nHost: faß.example:8080\r\nConnection: close\r\n\r\n",
        "an escaped Host field", "GET http://fa%C3%9F.example/v1 HTTP/1.1\r\nHost: fa%C3%9F.example\r\nConnection: close\r\n\r\n",
        "an upper case Host field in UTF-8", "GET http://FAß.EXAMPLE/v1 HTTP/1.1\r\nHost: FAß.EXAMPLE\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        "ASCII alone", "GET http://plain.example/v1 HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n"
    ));
  }

  @Test
  void keepsaHeadHandedOnEarlyAsTheWholeHeadOnceItsRequestLineEndedAndNoneBefore() {
    byte[] clientHello = new byte[517];
    System.arraycopy(new byte[] {0x16, 0x03, 0x01, 0x02, 0x00, 0x01}, 0, clientHello, 0, 6);
    List<String> heads = new ArrayList<>(headsJettyAccepts()
        .values()
        .stream()
        .map(Utf8HostRequestStreamTest::latin1)
        .toList());
    heads.addAll(List.of(
        new String(clientHello, StandardCharsets.ISO_8859_1) + "\r\n\r\n",
        "SSH-2.0-OpenSSH_9.9\r\n\r\n",
        "GET /x" + (char) 1 + " HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: a" + (char) 0xff + ".example\r\nAccept: */*\r\n\r\n",
        latin1("GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nX: a" + (char) 1 + "\r\n\r\n"),
        "GET http://a.example/ HTTP/1.1\r\nX: a" + (char) 1 + "\r\nHost: a" + (char) 0xff + ".example\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nX: a" + (char) 1 + "\r\nHost: a%FF.example\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nX: a" + (char) 1 + "\r\nHost: u@a.example\r\n\r\n",
        "G" + (char) 1 + "T http://a%FF.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: a" + (char) 0xff + ".example\r\nX: a" + (char) 1 + "\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: a" + (char) 0xff + (char) 1 + ".example\r\n\r\n"
    ));
    List<String> named = new ArrayList<>();
    List<String> wrong = new ArrayList<>();
    for (String head : heads) {
      byte[] wire = head.getBytes(StandardCharsets.ISO_8859_1);
      Utf8HostRequestStream whole = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
      whole.accept(wire);
      List<Object> wholeReading = List.of(whole.head(1), whole.sighted(1));
      for (int at = 1; at < wire.length; at++) {
        Utf8HostRequestStream split = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
        if (split.accept(Arrays.copyOfRange(wire, 0, at)).length == 0) {
          continue;
        }
        split.accept(Arrays.copyOfRange(wire, at, wire.length));
        boolean requestLineEnded = head.substring(0, at)
            .contains("\n");
        List<Object> reading = List.of(split.head(1), split.sighted(1));
        if (requestLineEnded) {
          named.add(head);
        }
        if (!reading.equals(requestLineEnded ? wholeReading : List.of(Optional.empty(), Optional.empty()))) {
          wrong.add("at " + at + " " + reading + " against " + wholeReading + " " + head.replace("\r\n", "|"));
        }
      }
    }

    assertThat(named)
        .isNotEmpty();
    assertThat(wrong)
        .isEmpty();
  }

  @Test
  void keepsNoMethodOrTargetForBytesWhoseFirstByteJettyRefusesHoweverTheyArrive() {
    byte[] longerThanaHead = new byte[9000];
    Arrays.fill(longerThanaHead, (byte) 'r');
    longerThanaHead[0] = 0x16;
    longerThanaHead[40] = ' ';
    Map<String, byte[]> arrivals = new LinkedHashMap<>();
    arrivals.put("held, a space and a line feed among the random bytes", SandboxProxyServerTest.clientHelloWithaSpaceAndaLineFeed());
    String random = "" + (char) 0x16 + (char) 3 + (char) 1 + " r@" + (char) 0xe4;
    arrivals.put("whole, an empty line among the random bytes", bytes(random + "/x HTTP/1.1\r\n\r\n"));
    arrivals.put("longer than a head with no line feed", longerThanaHead);
    arrivals.put("whole, a space first", bytes(" GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"));
    arrivals.put("whole, a byte above ASCII first", bytes((char) 0x80 + "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"));
    arrivals.put("whole, a NUL first", bytes((char) 0 + "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"));
    Map<String, String> named = new LinkedHashMap<>();
    for (Map.Entry<String, byte[]> arrival : arrivals.entrySet()) {
      Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
      stream.accept(arrival.getValue());
      named.put(arrival.getKey(), stream.head(1)
          .map(RawRequestHead::subject)
          .orElse("nothing kept"));
    }

    assertThat(named)
        .allSatisfy((arrival, subject) -> assertThat(subject)
            .isEqualTo("HTTP " + RawRequestHead.NO_TARGET));
  }

  @Test
  void handsOnaControlByteAfteraTargetsAuthorityOnceTheLayersReadingOfThatAuthorityIsKnown() {
    String readRequestLine = new String(Utf8HostRequestHead.read(utf8("GET http://faß.example/x HTTP/1.1\r\n"), unreadable -> {
    }), StandardCharsets.ISO_8859_1);
    Map<String, String> handedOn = new LinkedHashMap<>();
    Map<String, String> wanted = new LinkedHashMap<>();
    for (String unchanged : List.of(
        "GET http://u:FAKE-DECOY-NOT-REAL-aaaa@198.51.100.8:9871/x" + (char) 1 + "?token=FAKE-DECOY-NOT-REAL-aaaa",
        "GET http://198.51.100.8:9871/x" + (char) 1,
        "GET http://a.example?q" + (char) 1,
        "CONNECT a.example:443 HT" + (char) 1
    )) {
      handedOn.put(unchanged, new String(new Utf8HostRequestStream(8192, HttpCompliance.RFC9110)
          .accept(unchanged.getBytes(StandardCharsets.ISO_8859_1)), StandardCharsets.ISO_8859_1));
      wanted.put(unchanged, unchanged);
    }
    String rewrittenThenEnded = "GET http://faß.example/x HT" + (char) 1;
    handedOn.put(rewrittenThenEnded, released(new Utf8HostRequestStream(8192, HttpCompliance.RFC9110), rewrittenThenEnded));
    wanted.put(rewrittenThenEnded, readRequestLine.substring(0, readRequestLine.indexOf(" HTTP/1.1")) + " HT" + (char) 1);
    String rewrittenStillArriving = "GET http://faß.example/x" + (char) 1;
    handedOn.put(rewrittenStillArriving, released(new Utf8HostRequestStream(8192, HttpCompliance.RFC9110), rewrittenStillArriving));
    wanted.put(rewrittenStillArriving, "");

    assertThat(handedOn)
        .isEqualTo(wanted);
  }

  @Test
  void holdsaConnectTargetWholeUntilItsSpaceSinceItIsAllAuthority() {
    Map<String, Integer> handedOn = new LinkedHashMap<>();
    for (String held : List.of("CONNECT a.example/" + (char) 1, "CONNECT a.example?" + (char) 1, "CONNECT a.example#" + (char) 1)) {
      Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
      handedOn.put(held, stream.accept(bytes(held)).length);
    }

    assertThat(handedOn)
        .allSatisfy((held, released) -> assertThat(released)
            .isZero());
  }

  @Test
  void keepsNoReasonOfTheLayersFromaRequestLineJettysParserRefusesBeforeItsTarget() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);
    stream.accept(bytes("G" + (char) 1 + "T http://a%FF.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n"));

    assertThat(stream.head(1))
        .hasValueSatisfying(head -> assertThat(head.unreadable())
            .isEmpty());
  }

  @Test
  void handsOnEarlyOnlyaHeadJettyRefusesWhenItReceivesTheWholeHead() {
    Random random = new Random(QUOTED_SEED);
    List<String> wires = new ArrayList<>(fixedFramings());
    for (int framing = 0; framing < SPLIT_FRAMINGS; framing++) {
      wires.add(quotedBody(random));
    }
    headsJettyAccepts()
        .values()
        .forEach(head -> wires.add(latin1(head)));
    wires.addAll(List.of(
        "GET /x" + (char) 1 + " HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "SSH-2.0-OpenSSH_9.9\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: aÿ.example\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nX: a" + (char) 1 + "\r\n\r\n",
        latin1("GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\nX: a" + (char) 1 + "\r\n\r\n"),
        "GET /x\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\nHost: a.example\n\n"
    ));
    HttpCompliance compliance = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration()
        .getHttpCompliance();
    int early = 0;
    List<String> wrong = new ArrayList<>();
    for (String body : wires) {
      byte[] wire = (body + AFTER_THE_BODY)
          .getBytes(StandardCharsets.ISO_8859_1);
      Utf8HostRequestStream whole = new Utf8HostRequestStream(8192, compliance);
      byte[] wholeReleased = whole.accept(wire);
      List<Optional<SentTarget>> wholeSighted = List.of(whole.sighted(1), whole.sighted(2));
      Optional<String> wholeRefusal = jettysRefusal(wholeReleased, compliance);
      for (int at = 1; at < wire.length; at++) {
        Utf8HostRequestStream split = new Utf8HostRequestStream(8192, compliance);
        ByteArrayOutputStream released = new ByteArrayOutputStream();
        released.writeBytes(split.accept(Arrays.copyOfRange(wire, 0, at)));
        released.writeBytes(split.accept(Arrays.copyOfRange(wire, at, wire.length)));
        if (Arrays.equals(released.toByteArray(), wholeReleased) && List.of(split.sighted(1), split.sighted(2))
            .equals(wholeSighted)) {
          continue;
        }
        early++;
        Optional<String> refusal = jettysRefusal(released.toByteArray(), compliance);
        if (wholeRefusal.isEmpty() || !refusal.equals(wholeRefusal)) {
          wrong.add("at " + at + " " + refusal + " against " + wholeRefusal + " " + body);
        }
      }
    }

    assertThat(early)
        .isPositive();
    assertThat(wrong)
        .isEmpty();
  }

  @Test
  void releasesaHeadItFailsToReadUnchangedAndSightsNoTargetForItOrAnyLaterHead() {
    AtomicBoolean failed = new AtomicBoolean();
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110, sent -> {
      if (!failed.getAndSet(true)) {
        throw new IllegalStateException("a reading that fails once");
      }
      return SentTarget.of(sent, 8192, HttpCompliance.RFC9110);
    });
    byte[] wire = utf8(RAW + AFTER_THE_BODY);

    assertThat(stream.accept(wire))
        .isEqualTo(wire);
    assertThat(stream.head(1))
        .hasValue(new RawRequestHead("", "", Optional.of("a head the proxy could not read"), 1));
    assertThat(List.of(stream.sighted(1), stream.sighted(2)))
        .containsOnly(Optional.empty());
  }

  @Test
  void passesaHeadLongerThanTheLimitThatItFailsToReadThroughAndSightsNoTarget() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(64, HttpCompliance.RFC9110, sent -> {
      throw new IllegalStateException("a reading that fails");
    });
    String oversized = "GET http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nX-Long: " + "a".repeat(100) + "\r\n\r\n";

    assertThat(released(stream, oversized + RAW))
        .isEqualTo(latin1(oversized + RAW));
    assertThat(List.of(stream.sighted(1), stream.sighted(2)))
        .containsOnly(Optional.empty());
    assertThat(stream.head(1))
        .hasValue(new RawRequestHead("", "", Optional.of("a head the proxy could not read"), 1));
  }

  @Test
  void handsBackaHeadEndedInsideThatItFailsToReadAndSightsNoTargetForIt() {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110, sent -> {
      throw new IllegalStateException("a reading that fails");
    });
    String partial = "GET http://allowed.example/x HTTP/1.1\r\nHost: allo";
    stream.accept(utf8(partial));

    assertThat(stream.end())
        .isEqualTo(utf8(partial));
    assertThat(stream.sighted(1))
        .isEmpty();
    assertThat(stream.head(1))
        .hasValue(new RawRequestHead("", "", Optional.of("a head the proxy could not read"), 1));
  }

  @Test
  void sightsNoTargetOnlyForTheHeadsAfteraLaterHeadWhoseBodyItLostCountOf() {
    String post = "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n";
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    stream.accept((post + "Content-Length: 5\r\n\r\nabcde" + post + "Content-Length: 0000000000000000005\r\n\r\nabcde"
        + AFTER_THE_BODY)
        .getBytes(StandardCharsets.ISO_8859_1));

    assertThat(Stream.of(stream.sighted(1), stream.sighted(2), stream.sighted(3))
        .map(Optional::isPresent)
        .toList())
        .containsExactly(true, true, false);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("bodiesTheLayerCountsOrLoses")
  void sightsNoTargetOnlyForTheHeadsAfteraBodyItLostCountOf(String name, String body, boolean lost) {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, HttpCompliance.RFC9110);

    stream.accept((body + AFTER_THE_BODY)
        .getBytes(StandardCharsets.ISO_8859_1));

    assertThat(Stream.of(stream.sighted(1), stream.sighted(2))
        .map(Optional::isPresent)
        .toList())
        .containsExactly(true, !lost);
  }

  static Stream<Arguments> bodiesTheLayerCountsOrLoses() {
    String post = "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n";
    String chunked = post + "Transfer-Encoding: chunked\r\n\r\n";
    return Stream.of(
        Arguments.of("a length", post + "Content-Length: 5\r\n\r\nabcde", false),
        Arguments.of("chunks", chunked + "5\r\nabcde\r\n0\r\n\r\n", false),
        Arguments.of("no body", post + "\r\n", false),
        Arguments.of("a length of 19 digits", post + "Content-Length: 0000000000000000005\r\n\r\nabcde", true),
        Arguments.of("a coding that is not chunked", post + "Transfer-Encoding: gzip\r\n\r\nabcde", true),
        Arguments.of("a chunk size of 16 digits", chunked + "0000000000000005\r\nabcde\r\n0\r\n\r\n", true),
        Arguments.of("a chunk followed by more than its size", chunked + "5\r\nabcdef\r\n0\r\n\r\n", true),
        Arguments.of("a chunk line longer than its limit", chunked + "5;" + "x".repeat(8200) + "\r\nabcde\r\n0\r\n\r\n", true),
        Arguments.of("a trailer line longer than its limit", chunked + "0\r\nX: " + "x".repeat(8200) + "\r\n\r\n", true)
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("bodiesAndHowTheLayerCountsThemAgainstJetty")
  void losesTheCountOfaBodyJettyCountsOnlyOnaChunkSizeOfSixteenDigitsOraContentLengthOfNineteenOrMore(
      String name,
      String body,
      BodyCount count
  ) {
    HttpCompliance compliance = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration()
        .getHttpCompliance();
    byte[] wire = (body + AFTER_THE_BODY)
        .getBytes(StandardCharsets.ISO_8859_1);
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, compliance);
    stream.accept(wire);

    assertThat(BodyCount.of(jettysHeads(wire, compliance), stream.sighted(2)))
        .isEqualTo(count);
  }

  static Stream<Arguments> bodiesAndHowTheLayerCountsThemAgainstJetty() {
    String post = "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n";
    String chunked = post + "Transfer-Encoding: chunked\r\n\r\n";
    String chunks = "5\r\nabcde\r\n0\r\n\r\n";
    return Stream.of(
        Arguments.of("chunked", chunked + chunks, BodyCount.COUNTED),
        Arguments.of("a chunk size of 15 digits", chunked + "000000000000005\r\nabcde\r\n0\r\n\r\n", BodyCount.COUNTED),
        Arguments.of("a chunk size of 16 digits", chunked + "0000000000000005\r\nabcde\r\n0\r\n\r\n", BodyCount.LOST),
        Arguments.of("a last chunk size of 16 digits", chunked + "0000000000000000\r\n\r\n", BodyCount.LOST),
        Arguments.of("a chunk size of 17 digits", chunked + "00000000000000005\r\nabcde\r\n0\r\n\r\n", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("a chunk extension", chunked + "5;a=\"b;c\"\r\nabcde\r\n0;x\r\n\r\n", BodyCount.COUNTED),
        Arguments.of("a chunk size in upper case", chunked + "A\r\n0123456789\r\n0\r\n\r\n", BodyCount.COUNTED),
        Arguments.of("a trailer", chunked + "5\r\nabcde\r\n0\r\nX-T: 1\r\n\r\n", BodyCount.COUNTED),
        Arguments.of("a chunk ending in a line feed alone", chunked + "5\nabcde\n0\n\n", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("chunked in upper case", post + "Transfer-Encoding: CHUNKED\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("chunked after a comma", post + "Transfer-Encoding: chunked,\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("chunked after a space and a comma", post + "Transfer-Encoding: chunked ,\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("chunked after two commas", post + "Transfer-Encoding: chunked,,\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("gzip and chunked after a comma", post + "Transfer-Encoding: gzip, chunked,\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("chunked behind a comma", post + "Transfer-Encoding: ,chunked\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("chunked behind an empty field", post + "Transfer-Encoding:\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks,
            BodyCount.COUNTED),
        Arguments.of("gzip and chunked", post + "Transfer-Encoding: gzip, chunked\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("gzip and chunked in two fields", post + "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks,
            BodyCount.COUNTED),
        Arguments.of("chunked between tabs", post + "Transfer-Encoding:\tchunked\t\r\n\r\n" + chunks, BodyCount.COUNTED),
        Arguments.of("chunked quoted", post + "Transfer-Encoding: \"chunked\"\r\n\r\n" + chunks, BodyCount.REFUSED_BY_JETTY),
        Arguments.of("chunked with a parameter", post + "Transfer-Encoding: chunked;q=1\r\n\r\n" + chunks, BodyCount.REFUSED_BY_JETTY),
        Arguments.of("chunked twice", post + "Transfer-Encoding: chunked, chunked\r\n\r\n" + chunks, BodyCount.REFUSED_BY_JETTY),
        Arguments.of("chunked then gzip in two fields", post + "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n" + chunks,
            BodyCount.REFUSED_BY_JETTY),
        Arguments.of("gzip alone", post + "Transfer-Encoding: gzip\r\n\r\nabcde", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("an empty coding", post + "Transfer-Encoding:\r\n\r\n", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("chunked with a length", post + "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n" + chunks,
            BodyCount.REFUSED_BY_JETTY),
        Arguments.of("a length", post + "Content-Length: 5\r\n\r\nabcde", BodyCount.COUNTED),
        Arguments.of("a length of 18 digits", post + "Content-Length: 000000000000000005\r\n\r\nabcde", BodyCount.COUNTED),
        Arguments.of("a length of 19 digits", post + "Content-Length: 0000000000000000005\r\n\r\nabcde", BodyCount.LOST),
        Arguments.of("a zero length of 19 digits", post + "Content-Length: 0000000000000000000\r\n\r\n", BodyCount.LOST),
        Arguments.of("a length of 20 digits", post + "Content-Length: 00000000000000000005\r\n\r\nabcde", BodyCount.LOST),
        Arguments.of("a length of 40 digits", post + "Content-Length: " + "0".repeat(39) + "5\r\n\r\nabcde", BodyCount.LOST),
        Arguments.of("a length between tabs", post + "Content-Length:\t5\t\r\n\r\nabcde", BodyCount.COUNTED),
        Arguments.of("a length twice", post + "Content-Length: 5\r\nContent-Length: 5\r\n\r\nabcde", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("a length listed twice", post + "Content-Length: 5, 5\r\n\r\nabcde", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("a length with a sign", post + "Content-Length: +5\r\n\r\nabcde", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("a length after a comma", post + "Content-Length: 5,\r\n\r\nabcde", BodyCount.REFUSED_BY_JETTY),
        Arguments.of("a length on a GET", "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 5\r\n\r\nabcde",
            BodyCount.COUNTED),
        Arguments.of("no length", post + "\r\n", BodyCount.COUNTED)
    );
  }

  @Test
  void losesTheCountOfNoGeneratedFramingButaChunkSizeOfSixteenDigitsOraContentLengthOfNineteenOrMore() {
    HttpCompliance compliance = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration()
        .getHttpCompliance();
    Random random = new Random(GENERATED_SEED);
    List<String> lostElsewhere = new ArrayList<>();
    List<String> misread = new ArrayList<>();
    int lost = 0;
    for (int framing = 0; framing < GENERATED_FRAMINGS; framing++) {
      String body = generatedBody(random);
      byte[] wire = (body + AFTER_THE_BODY)
          .getBytes(StandardCharsets.ISO_8859_1);
      Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, compliance);
      stream.accept(wire);
      BodyCount count = BodyCount.of(jettysHeads(wire, compliance), stream.sighted(2));
      if (count == BodyCount.MISREAD) {
        misread.add(body);
      }
      if (count == BodyCount.LOST) {
        lost++;
        if (!LISTED_LOSS.matcher(body)
            .find()) {
          lostElsewhere.add(body);
        }
      }
    }

    assertThat(lost)
        .isPositive();
    assertThat(lostElsewhere)
        .isEmpty();
    assertThat(misread)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("codingsJettysListReaderRefuses")
  void readsaTransferEncodingJettysListReaderRefusesWithoutThrowing(String name, String codings) {
    HttpCompliance compliance = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration()
        .getHttpCompliance();
    byte[] wire = ("POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: " + codings
        + "\r\n\r\n5\r\nabcde\r\n0\r\n\r\n" + AFTER_THE_BODY)
        .getBytes(StandardCharsets.ISO_8859_1);
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, compliance);

    assertThat(stream.accept(wire))
        .isEqualTo(wire);
    assertThat(jettysHeads(wire, compliance))
        .hasSize(1);
  }

  static Stream<Arguments> codingsJettysListReaderRefuses() {
    return Stream.of(
        Arguments.of("an unclosed quote", "\"chunked"),
        Arguments.of("an unclosed quote after a member", "gzip, \"x"),
        Arguments.of("a lone quote", "\""),
        Arguments.of("whitespace inside a parameter", "gzip;q =1, chunked"),
        Arguments.of("a quote inside a token", "ch\"unked")
    );
  }

  @Test
  void losesTheCountOfaGeneratedFramingJettyCountsExactlyWhenItHoldsaChunkSizeOfSixteenDigitsOraContentLengthOfNineteenOrMore() {
    HttpCompliance compliance = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration()
        .getHttpCompliance();
    Random random = new Random(QUOTED_SEED);
    List<String> bodies = new ArrayList<>(fixedFramings());
    for (int framing = 0; framing < QUOTED_FRAMINGS; framing++) {
      bodies.add(quotedBody(random));
    }
    List<String> wrong = new ArrayList<>();
    int lost = 0;
    for (String body : bodies) {
      byte[] wire = (body + AFTER_THE_BODY)
          .getBytes(StandardCharsets.ISO_8859_1);
      List<String> jettys = jettysHeads(wire, compliance);
      String whole = layersCount(wire, jettys, compliance, wire.length);
      boolean listed = EXACTLY_LISTED_LOSS.matcher(body)
          .find();
      lost += whole.equals("LOST") ? 1 : 0;
      if (whole.startsWith("THROWS") || whole.equals("MISREAD")
          || whole.equals("LOST") != listed && !whole.equals("REFUSED_BY_JETTY")) {
        wrong.add(whole + " " + body);
      }
      for (int piece : List.of(1, 7)) {
        String split = layersCount(wire, jettys, compliance, piece);
        if (!split.equals(whole)) {
          wrong.add("in pieces of " + piece + " " + split + " against " + whole + " " + body);
        }
      }
    }

    assertThat(lost)
        .isPositive();
    assertThat(wrong)
        .isEmpty();
  }

  private static String layersCount(byte[] wire, List<String> jettys, HttpCompliance compliance, int piece) {
    Utf8HostRequestStream stream = new Utf8HostRequestStream(8192, compliance);
    try {
      for (int at = 0; at < wire.length; at += piece) {
        stream.accept(Arrays.copyOfRange(wire, at, Math.min(wire.length, at + piece)));
      }
    } catch (RuntimeException thrown) {
      return "THROWS " + thrown;
    }
    return BodyCount.of(jettys, stream.sighted(2))
        .name();
  }

  private static List<String> fixedFramings() {
    String post = "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n";
    String chunks = "5\r\nabcde\r\n0\r\n\r\n";
    List<String> framings = new ArrayList<>();
    Stream.of(
            "gzip\r\n chunked", "\r\n chunked", "chunked\r\n ,", "chunked\r\n\t", "\"a,b\", chunked", "chunked, \"\"", "chunked,\"\"",
            "\"\",chunked", "chunked, ,", "gzip, \"x\", chunked", "chunked" + (char) 0xa0, "chunked" + (char) 0x0b, "chunked\f",
            "chunked" + (char) 0
        )
        .forEach(codings -> framings.add(post + "Transfer-Encoding: " + codings + "\r\n\r\n" + chunks));
    framings.addAll(List.of(
        post + "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks,
        post + "Transfer-Encoding: chunked\r\nTransfer-Encoding:\r\n\r\n" + chunks,
        post + "Transfer-Encoding: chunked,\r\nTransfer-Encoding: ,\r\n\r\n" + chunks,
        post + "Transfer-Encoding:\r\nContent-Length: 5\r\n\r\nabcde",
        post + "Content-Length: 5\r\nTransfer-Encoding:\r\n\r\nabcde",
        post + "Transfer-Encoding: ,\r\nContent-Length: 5\r\n\r\nabcde",
        post + "Transfer-Encoding : chunked\r\n\r\n" + chunks,
        post + "Transfer-Encoding\t: chunked\r\n\r\n" + chunks,
        post + " Transfer-Encoding: chunked\r\n\r\n" + chunks,
        post + "X: a\rTransfer-Encoding: chunked\r\n\r\n" + chunks,
        post.replace("\r\n", "\n") + "Transfer-Encoding: chunked\n\n5\nabcde\n0\n\n",
        post.replace("\r\n", "\n") + "Transfer-Encoding: chunked\n\n" + chunks,
        post.replace("\r\n", "\n") + "Content-Length: 5\n\nabcde",
        post + "Transfer-Encoding: chunked\r\n\r\n5 ;a=\"b;c\"\r\nabcde\r\n0\r\n\r\n",
        post + "Transfer-Encoding: chunked\r\n\r\n5;a=\"b\r\nc\"\r\nabcde\r\n0\r\n\r\n",
        post + "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\nX: a\r\n b\r\n\r\n",
        post + "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\nX:\r\n\r\n",
        post + "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\n",
        post + "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\n0\r\n\r\n"
    ));
    return framings;
  }

  private static String quotedBody(Random random) {
    StringBuilder head = new StringBuilder("POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n");
    boolean coded = false;
    int fields = 1 + random.nextInt(3);
    for (int field = 0; field < fields; field++) {
      int kind = random.nextInt(8);
      if (kind == 0) {
        head.append(random.nextBoolean() ? "Content-Length:" : "content-length:")
            .append(pick(random, QUOTED_SPACES))
            .append(pick(random, QUOTED_LENGTHS))
            .append("\r\n");
      } else if (kind == 1) {
        head.append("X-A: chunked\r\n");
      } else {
        coded = true;
        StringBuilder value = new StringBuilder(pick(random, QUOTED_CODINGS));
        int members = random.nextInt(3);
        for (int member = 0; member < members; member++) {
          value.append(pick(random, QUOTED_SEPARATORS))
              .append(pick(random, QUOTED_CODINGS));
        }
        if (random.nextInt(4) == 0) {
          value.append(pick(random, QUOTED_SEPARATORS));
        }
        if (random.nextInt(10) == 0) {
          value.append("\r\n")
              .append(random.nextBoolean() ? " " : "\t")
              .append(pick(random, QUOTED_CODINGS));
        }
        head.append(pick(random, QUOTED_NAMES))
            .append(':')
            .append(pick(random, QUOTED_SPACES))
            .append(value)
            .append(pick(random, QUOTED_SPACES))
            .append("\r\n");
      }
    }
    head.append("\r\n");
    String body = head + (coded ? (random.nextInt(5) == 0 ? "0000000000000005" : "5") + "\r\nabcde\r\n0\r\n\r\n" : "abcde");
    return random.nextInt(8) == 0 ? body.replace("\r\n", "\n") : body;
  }

  private static String generatedBody(Random random) {
    StringBuilder head = new StringBuilder("POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n");
    boolean coded = false;
    int fields = 1 + random.nextInt(2);
    for (int field = 0; field < fields; field++) {
      if (random.nextInt(4) == 0) {
        head.append("Content-Length:")
            .append(random.nextBoolean() ? " " : "")
            .append(pick(random, GENERATED_LENGTHS))
            .append("\r\n");
      } else {
        coded = true;
        StringBuilder codings = new StringBuilder(pick(random, GENERATED_CODINGS));
        int members = random.nextInt(3);
        for (int member = 0; member < members; member++) {
          codings.append(pick(random, GENERATED_SEPARATORS))
              .append(pick(random, GENERATED_CODINGS));
        }
        if (random.nextInt(3) == 0) {
          codings.append(pick(random, GENERATED_SEPARATORS));
        }
        head.append(random.nextBoolean() ? "Transfer-Encoding:" : "transfer-encoding:")
            .append(random.nextBoolean() ? " " : "")
            .append(codings)
            .append("\r\n");
      }
    }
    head.append("\r\n");
    return head + (coded ? pick(random, GENERATED_SIZES) + "\r\nabcde\r\n" + pick(random, GENERATED_ENDS) : "abcde");
  }

  private static String pick(Random random, List<String> choices) {
    return choices.get(random.nextInt(choices.size()));
  }

  private static List<String> jettysHeads(byte[] wire, HttpCompliance compliance) {
    List<String> heads = new ArrayList<>();
    AtomicBoolean complete = new AtomicBoolean();
    HttpParser parser = new HttpParser(new HttpParser.RequestHandler() {
      @Override
      public void startRequest(String method, String uri, HttpVersion version) {
        heads.add(method + " " + uri);
      }

      @Override
      public void parsedHeader(HttpField field) {
      }

      @Override
      public boolean headerComplete() {
        return false;
      }

      @Override
      public boolean content(ByteBuffer item) {
        item.position(item.limit());
        return false;
      }

      @Override
      public boolean contentComplete() {
        return false;
      }

      @Override
      public boolean messageComplete() {
        complete.set(true);
        return true;
      }

      @Override
      public void earlyEOF() {
      }
    }, 8192, compliance);
    ByteBuffer buffer = ByteBuffer.wrap(wire);
    while (buffer.hasRemaining() && !parser.isState(HttpParser.State.CLOSE) && !parser.isState(HttpParser.State.CLOSED)) {
      parser.parseNext(buffer);
      if (complete.getAndSet(false)) {
        parser.reset();
      }
    }
    return heads;
  }

  private static Optional<String> jettysRefusal(byte[] released, HttpCompliance compliance) {
    List<String> heads = new ArrayList<>();
    List<String> refusal = new ArrayList<>();
    AtomicBoolean complete = new AtomicBoolean();
    HttpParser parser = new HttpParser(new HttpParser.RequestHandler() {
      @Override
      public void startRequest(String method, String uri, HttpVersion version) {
        heads.add(method + " " + uri);
      }

      @Override
      public void parsedHeader(HttpField field) {
      }

      @Override
      public boolean headerComplete() {
        return false;
      }

      @Override
      public boolean content(ByteBuffer item) {
        item.position(item.limit());
        return false;
      }

      @Override
      public boolean contentComplete() {
        return false;
      }

      @Override
      public boolean messageComplete() {
        complete.set(true);
        return true;
      }

      @Override
      public void badMessage(HttpException failure) {
        refusal.add("after " + heads.size() + " request lines " + failure.getCode() + " " + failure.getReason());
      }

      @Override
      public void earlyEOF() {
      }
    }, 8192, compliance);
    ByteBuffer buffer = ByteBuffer.wrap(released);
    while (buffer.hasRemaining() && refusal.isEmpty() && !parser.isState(HttpParser.State.CLOSE)
        && !parser.isState(HttpParser.State.CLOSED)) {
      parser.parseNext(buffer);
      if (complete.getAndSet(false)) {
        parser.reset();
      }
    }
    return refusal.stream()
        .findFirst();
  }

  private static String released(Utf8HostRequestStream stream, String input) {
    return new String(stream.accept(utf8(input)), StandardCharsets.ISO_8859_1);
  }

  private static String latin1(String text) {
    return new String(utf8(text), StandardCharsets.ISO_8859_1);
  }

  private static byte[] bytes(String latin1) {
    return latin1.getBytes(StandardCharsets.ISO_8859_1);
  }

  private static byte[] utf8(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }
}
