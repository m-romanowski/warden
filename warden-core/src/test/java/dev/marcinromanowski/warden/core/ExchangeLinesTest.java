package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ExchangeLinesTest {

  @ParameterizedTest(name = "U+{0}")
  @CsvSource({"000A, \\x0a", "000D, \\x0d", "0085, \\u0085", "2028, \\u2028", "202E, \\u202e", "3164, \\u3164", "E0100, \\U000e0100"})
  void writesNoCharacteraReaderCannotSeeAsItselfWhateverLineItIsHanded(String hex, String escape) {
    List<String> written = new CopyOnWriteArrayList<>();
    ExchangeLines lines = new ExchangeLines(written::add, OptionalLong::empty);
    String unseen = Character.toString(Integer.parseInt(hex, 16));

    lines.write("proxy started a" + unseen + "b");
    lines.decided("HTTP GET http://a" + unseen + "b/ decision=ALLOW");

    assertThat(written)
        .containsExactly("proxy started a" + escape + "b", "HTTP GET http://a" + escape + "b/ decision=ALLOW");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "HTTP GET http://a\\\\x0ab/ refused=400 Illegal character VCHAR='\\\\'",
      "HTTP GET http://\\xffa\\u202eb.example/ refused=400 the request target is no valid UTF-8"
  })
  void leavesaLineItsSourceAlreadyEscapedAsItIs(String line) {
    List<String> written = new CopyOnWriteArrayList<>();

    new ExchangeLines(written::add, OptionalLong::empty)
        .write(line);

    assertThat(written)
        .containsExactly(line);
  }
}
