package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ServiceRouteExchangeTest {

  private static final String CHUNKED = "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
  private static final String NEXT = "GET /b HTTP/1.1\r\nHost: x\r\n\r\n";

  @ParameterizedTest(name = "{0}")
  @CsvSource({
      "7fffffffffffffff, CHUNK_DATA",
      "00007fffffffffffffff, CHUNK_DATA",
      "8000000000000000, IGNORED",
      "00008000000000000000, IGNORED",
      "ffffffffffffffff, IGNORED"
  })
  void takesChunkSizeUpToTheLargestSignedLongAndIgnoresTheRequestAboveIt(String size, ExchangeState after) {
    ServiceRouteExchange exchange = fed(CHUNKED + size + "\r\n", new AtomicInteger());

    assertThat(exchange.state())
        .isEqualTo(after);
  }

  @ParameterizedTest(name = "quoted value of {0} bytes")
  @ValueSource(ints = {100, 4000, 32000, 65528})
  void chunkExtensionWithQuotedValueUpToTheLineLimitIsAnsweredOnceThenTheNextRequest(int length) {
    AtomicInteger answers = new AtomicInteger();

    fed(CHUNKED + "4;a=\"" + "x".repeat(length) + "\"\r\nbody\r\n0\r\n\r\n" + NEXT, answers);

    assertThat(answers)
        .hasValue(2);
  }

  @ParameterizedTest(name = "{0} extensions")
  @ValueSource(ints = {10, 4000, 16000, 32766})
  void chunkLineWithExtensionsUpToTheLineLimitIsAnsweredOnceThenTheNextRequest(int count) {
    AtomicInteger answers = new AtomicInteger();

    fed(CHUNKED + "4" + ";a".repeat(count) + "\r\nbody\r\n0\r\n\r\n" + NEXT, answers);

    assertThat(answers)
        .hasValue(2);
  }

  @Test
  void chunkLineOneBytePastTheLineLimitIsIgnored() {
    AtomicInteger answers = new AtomicInteger();

    ServiceRouteExchange exchange = fed(CHUNKED + "4" + ";a".repeat(32766) + "aa\r\nbody\r\n0\r\n\r\n" + NEXT, answers);

    assertThat(answers)
        .hasValue(0);
    assertThat(exchange.state())
        .isEqualTo(ExchangeState.IGNORED);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "quoted pair holding a byte above 0x7f|4;a=\"x\\\351y\"\r\nbody\r\n0\r\n\r\n",
      "trailer value holding a byte above 0x7f|4\r\nbody\r\n0\r\nT: \351\r\n\r\n",
      "trailer with an empty value|4\r\nbody\r\n0\r\nT:\r\n\r\n",
      "trailer value with a tab inside|4\r\nbody\r\n0\r\nT: a\tb\r\n\r\n",
      "space before the lone final semicolon|4 ;\r\nbody\r\n0\r\n\r\n",
      "final semicolon after an extension|4;a=b;\r\nbody\r\n0\r\n\r\n",
      "tab around the equals sign|4;a\t=\tb\r\nbody\r\n0\r\n\r\n",
      "twenty-digit size with leading zeros|00000000000000000004\r\nbody\r\n0\r\n\r\n",
      "quoted value holding an escaped quote|4;a=\"x\\\"y\"\r\nbody\r\n0\r\n\r\n",
      "quoted value holding a byte above 0x7f|4;a=\"x\205y\"\r\nbody\r\n0\r\n\r\n",
      "leading spaces before the size|  4\r\nbody\r\n0\r\n\r\n",
      "lone final semicolon|4;\r\nbody\r\n0\r\n\r\n",
      "extension name of every token punctuation byte|4;!#$%&'*+-.^_`|~=x\r\nbody\r\n0\r\n\r\n"
  })
  void shapeInsideTheGrammarOrStatedLeniencyIsAnsweredOnceThenTheNextRequest(String shape) {
    AtomicInteger answers = new AtomicInteger();

    fed(CHUNKED + shape.substring(shape.indexOf('|') + 1) + NEXT, answers);

    assertThat(answers)
        .hasValue(2);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "space after the final semicolon|4; \r\nbody\r\n0\r\n\r\n",
      "space after an extension|4;a \r\nbody\r\n0\r\n\r\n",
      "quoted value then a token|4;a=\"x\"y\r\nbody\r\n0\r\n\r\n",
      "trailer name with a space before the colon|4\r\nbody\r\n0\r\nT : v\r\n\r\n",
      "trailer value holding a NUL|4\r\nbody\r\n0\r\nT: a\000b\r\n\r\n",
      "trailer value holding DEL|4\r\nbody\r\n0\r\nT: a\177b\r\n\r\n",
      "tab before the size|\t4\r\nbody\r\n0\r\n\r\n",
      "byte 0x85 in an extension name|4;a\205\r\nbody\r\n0\r\n\r\n",
      "stray carriage return in an extension|4;a\r\r\nbody\r\n0\r\n\r\n",
      "stray carriage return in a quoted extension value|4;a=\"x\ry\"\r\nbody\r\n0\r\n\r\n",
      "quoted pair escaping a carriage return|4;a=\"x\\\ry\"\r\nbody\r\n0\r\n\r\n",
      "equals sign with no value|4;a=\r\nbody\r\n0\r\n\r\n",
      "chunk line with an extension and no size|;a\r\nbody\r\n0\r\n\r\n",
      "empty chunk line|\r\nbody\r\n0\r\n\r\n"
  })
  void shapeOutsideTheGrammarIsIgnoredWithTheRestOfTheConnection(String shape) {
    AtomicInteger answers = new AtomicInteger();

    ServiceRouteExchange exchange = fed(CHUNKED + shape.substring(shape.indexOf('|') + 1) + NEXT, answers);

    assertThat(answers)
        .hasValue(0);
    assertThat(exchange.state())
        .isEqualTo(ExchangeState.IGNORED);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "quoted value",
      "quoted pairs",
      "extensions",
      "extensions with values",
      "extensions with blanks",
      "leading spaces",
      "blanks before the lone final semicolon",
      "leading zeros",
      "trailer"
  })
  void scanOfTheLongestLegalLineRunsInSmallStackAtCostThatGrowsWithTheLineAndNoFaster(String shape)
      throws InterruptedException {
    AtomicReference<Throwable> failure = new AtomicReference<>();
    double[] readsPerByte = new double[2];
    Thread small = new Thread(null, () -> {
      try {
        readsPerByte[0] = readsPerByteOfaScan(shape, 65536);
        readsPerByte[1] = readsPerByteOfaScan(shape, 16384);
      } catch (RuntimeException | Error scanFailure) {
        failure.set(scanFailure);
      }
    }, "chunk-line-small-stack", 64 * 1024);
    small.start();
    small.join();

    assertThat(failure.get())
        .isNull();
    assertThat(readsPerByte[0])
        .isLessThan(2 * readsPerByte[1]);
  }

  @Test
  void headOfBareLineFeedsUpToTheLimitCostsWhatItsLengthCostsAndNoMore() {
    long quarter = nanosToFeed("POST /a HTTP/1.1\r\n" + "\n".repeat(16000));
    long full = nanosToFeed("POST /a HTTP/1.1\r\n" + "\n".repeat(64000));

    assertThat((double) full / quarter)
        .isLessThan(8.0);
  }

  @Test
  void headOfExactlyTheLimitIsAnsweredAndOneByteMoreIsIgnored() {
    String opening = "GET /a HTTP/1.1\r\nX: ";
    String closing = "\r\n\r\n";
    String atTheLimit = opening + "a".repeat(ServiceRouteExchange.HEAD_LIMIT - opening.length() - closing.length()) + closing;
    String pastTheLimit = opening + "a".repeat(ServiceRouteExchange.HEAD_LIMIT - opening.length() - closing.length() + 1) + closing;
    AtomicInteger atTheLimitAnswers = new AtomicInteger();
    AtomicInteger pastTheLimitAnswers = new AtomicInteger();

    fed(atTheLimit, atTheLimitAnswers);
    ServiceRouteExchange ignored = fed(pastTheLimit, pastTheLimitAnswers);

    assertThat(atTheLimitAnswers)
        .hasValue(1);
    assertThat(pastTheLimitAnswers)
        .hasValue(0);
    assertThat(ignored.state())
        .isEqualTo(ExchangeState.IGNORED);
  }

  @Test
  void requestPipelinedBehindAnotherAndLedByAnEmptyLineIsAnsweredOnce() {
    AtomicInteger answers = new AtomicInteger();

    fed("GET /a HTTP/1.1\r\nHost: x\r\n\r\n\r\n" + NEXT, answers);

    assertThat(answers)
        .hasValue(2);
  }

  private static long nanosToFeed(String head) {
    long best = Long.MAX_VALUE;
    for (int round = 0; round < 10; round++) {
      long start = System.nanoTime();
      fed(head, new AtomicInteger());
      best = Math.min(best, System.nanoTime() - start);
    }
    return best;
  }

  private static double readsPerByteOfaScan(String shape, int bytes) {
    CountedReads line = new CountedReads(longestLegalLine(shape, bytes));
    if (shape.equals("trailer") ? !ChunkLine.isTrailerField(line) : ChunkLine.sizeOf(line)
        .isEmpty()) {
      throw new IllegalStateException(shape + " refused");
    }
    if (line.copies() > 0) {
      throw new IllegalStateException(shape + " scan copied the line " + line.copies() + " times, and no count sees work on a copy");
    }
    return (double) line.reads() / line.length();
  }

  private static String longestLegalLine(String shape, int bytes) {
    int room = bytes - 2;
    return switch (shape) {
      case "quoted value" -> "4;a=\"" + "x".repeat(room - 6) + "\"";
      case "quoted pairs" -> "4;a=\"" + "\\x".repeat((room - 6) / 2) + "\"";
      case "extensions" -> "4" + ";a".repeat((room - 1) / 2);
      case "extensions with values" -> "4" + ";a=b".repeat((room - 1) / 4);
      case "extensions with blanks" -> "4" + " ; a = b".repeat((room - 1) / 8);
      case "leading spaces" -> " ".repeat(room - 1) + "4";
      case "blanks before the lone final semicolon" -> "4" + "\t".repeat(room - 2) + ";";
      case "leading zeros" -> "0".repeat(room - 1) + "4";
      case "trailer" -> "T:" + "v".repeat(room - 2);
      default -> throw new IllegalArgumentException(shape);
    };
  }

  private static ServiceRouteExchange fed(String bytes, AtomicInteger answers) {
    ServiceRouteExchange exchange = new ServiceRouteExchange(reply -> {
      String text = new String(reply, StandardCharsets.ISO_8859_1);
      if (text.startsWith("HTTP/1.1 200")) {
        answers.incrementAndGet();
      }
    });
    byte[] request = bytes.getBytes(StandardCharsets.ISO_8859_1);
    for (int at = 0; at < request.length; at += 8192) {
      byte[] piece = Arrays.copyOfRange(request, at, Math.min(request.length, at + 8192));
      exchange.received(piece, piece.length);
    }
    return exchange;
  }
}
