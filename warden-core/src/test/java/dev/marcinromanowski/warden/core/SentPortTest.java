package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.stream.IntStream;
import org.eclipse.jetty.util.HostPort;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class SentPortTest {

  @ParameterizedTest
  @CsvSource({
      "a.example, true", "a.example:1, true", "a.example:65535, true", "a.example:00080, true",
      "a.example:, false", "a.example:0, false", "a.example:65536, false", "a.example:065535, false", "a.example:+81, false",
      "a.example:0x10, false", "[2001:db8::8], true", "[2001:db8::8]:81, true", "[2001:db8::8]:, false", "[2001:db8::8]:0, false",
      "[2001:db8::8]:065535, false", "u@a.example:81, true", "u@a.example:0, false",
      "2001:db8::8, true", "2001:db8::ab, true", "2001:db8::0, true", "2001:db8::8:0, true", "::ffff:1.2.3.4, true", "::1, true",
      ":81, true", ":4294967377, false", ":, false", "u@:4294967377, false"
  })
  void readsaPortFromWhatTheClientWrote(String authority, boolean readable) {
    assertThat(SentPort.readable(authority))
        .isEqualTo(readable);
  }

  @Test
  void refusesNoPortWhereJettyReadsNone() {
    IntStream.rangeClosed(0, 0xffff)
        .mapToObj(group -> "2001:db8::" + Integer.toHexString(group))
        .forEach(address -> {
          assertThat(new HostPort(address).hasPort())
              .isFalse();
          assertThat(SentPort.readable(address))
              .isTrue();
        });
  }
}
