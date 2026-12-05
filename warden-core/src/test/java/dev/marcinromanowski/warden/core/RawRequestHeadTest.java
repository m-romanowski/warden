package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class RawRequestHeadTest {

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a request line with no space | XYZ\\r\\n\\r\\n | HTTP XYZ <no target>",
      "a request line with no space and fields that hold one | XYZ\\r\\nHost: a b\\r\\n\\r\\n | HTTP XYZ <no target>",
      "a carriage return Jetty reads as a bad line end | \\r\\r\\nGET http://a.example:99999/ HTTP/1.1\\r\\n\\r\\n | HTTP <no target>",
      "a target with no version | GET http://a.example/\\r\\nHost: a b\\r\\n\\r\\n | HTTP GET http://a.example/",
      "a tunnel target that is no UTF-8 | CONNECT a\\xffb.example:1 HTTP/1.1\\r\\n\\r\\n | CONNECT a\\xffb.example:1",
      "a character outside the basic plane | GET http://\\xff\\xf0\\x9f\\x98\\x80.example/ HTTP/1.1\\r\\n\\r\\n"
          + " | HTTP GET http://\\xff😀.example/",
      "a character cut at the end of the head | GET http://a.example/\\xf0\\x9f | HTTP GET http://a.example/\\xf0\\x9f",
      "a literal backslash beside a byte that is no UTF-8 | GET http://\\xff\\x5cx0a.example/ HTTP/1.1\\r\\n\\r\\n"
          + " | HTTP GET http://\\xff\\\\x0a.example/",
      "a right-to-left override beside a byte that is no UTF-8 | GET http://\\xffa\\xe2\\x80\\xaeb.example/ HTTP/1.1\\r\\n\\r\\n"
          + " | HTTP GET http://\\xffa\\u202eb.example/",
      "a trailing carriage return beside a format character | X\\xe2\\x80\\x8bY\\r\\n\\r\\n | HTTP X\\u200bY <no target>"
  })
  void spellsTheMethodAndTargetOfTheRequestLineAlone(String name, String head, String subject) {
    assertThat(RawRequestHead.read(bytes(head), Optional.empty(), 1)
        .subject())
        .isEqualTo(subject);
  }

  @Test
  void boundsTheTargetItKeeps() {
    String head = "GET http://a.example/" + "p".repeat(7000) + " HTTP/1.1\r\n\r\n";

    assertThat(RawRequestHead.read(head.getBytes(StandardCharsets.ISO_8859_1), Optional.empty(), 1)
        .subject())
        .isEqualTo("HTTP GET http://a.example/" + "p".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - "http://a.example/...".length()) + "...");
  }

  @Test
  void boundsTheMethodItKeeps() {
    String head = "M".repeat(6000) + " http://a.example/ HTTP/1.1\r\n\r\n";

    assertThat(RawRequestHead.read(head.getBytes(StandardCharsets.ISO_8859_1), Optional.empty(), 1)
        .subject())
        .isEqualTo("HTTP " + "M".repeat(DiagnosticsTarget.MAXIMUM_METHOD_LENGTH - 3) + "... http://a.example/");
  }

  private static byte[] bytes(String escaped) {
    StringBuilder text = new StringBuilder();
    int index = 0;
    while (index < escaped.length()) {
      if (escaped.startsWith("\\r", index)) {
        text.append('\r');
        index += 2;
      } else if (escaped.startsWith("\\n", index)) {
        text.append('\n');
        index += 2;
      } else if (escaped.startsWith("\\x", index)) {
        text.append((char) Integer.parseInt(escaped.substring(index + 2, index + 4), 16));
        index += 4;
      } else {
        text.append(escaped.charAt(index));
        index++;
      }
    }
    return text.toString()
        .getBytes(StandardCharsets.ISO_8859_1);
  }
}
