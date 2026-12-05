package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class DiagnosticsTargetTest {

  @Test
  void keepsaTargetWithinTheBoundAsItIs() {
    assertThat(DiagnosticsTarget.spelled("http://allowed.example/v1"))
        .isEqualTo("http://allowed.example/v1");
  }

  @Test
  void cutsaLongerTargetAtTheBoundAndSaysSo() {
    String spelled = DiagnosticsTarget.spelled("http://allowed.example/" + "p".repeat(7000));

    assertThat(spelled)
        .hasSize(DiagnosticsTarget.MAXIMUM_LENGTH)
        .startsWith("http://allowed.example/ppp")
        .endsWith("p...");
  }

  @Test
  void neverSplitsaCharacterOutsideTheBasicPlaneAtTheBound() {
    String wide = Character.toString(0x1F600);
    String spelled = DiagnosticsTarget.spelled("a".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 4) + wide.repeat(10));

    assertThat(spelled.codePoints()
        .filter(codePoint -> Character.getType(codePoint) == Character.SURROGATE))
        .isEmpty();
    assertThat(spelled)
        .endsWith("...");
  }

  @Test
  void escapesEveryControlCharacterSoaLineStaysOneLine() {
    assertThat(DiagnosticsTarget.spelled("a\r\nb" + Character.toString(0) + "c" + Character.toString(0x7f)))
        .isEqualTo("a\\x0d\\x0ab\\x00c\\x7f");
  }

  @Test
  void keepsaTargetOfExactlyTheBoundUncut() {
    String bound = "p".repeat(DiagnosticsTarget.MAXIMUM_LENGTH);

    assertThat(DiagnosticsTarget.spelled(bound))
        .isEqualTo(bound);
  }

  @Test
  void escapesEveryC1ControlAndEveryUnicodeLineOrParagraphSeparator() {
    String spelled = DiagnosticsTarget.spelled(
        "a" + Character.toString(0x80) + "b" + Character.toString(0x85) + "c" + Character.toString(0x9f) + "d"
            + Character.toString(0x2028) + "e" + Character.toString(0x2029) + "f"
    );

    assertThat(spelled)
        .isEqualTo("a\\u0080b\\u0085c\\u009fd\\u2028e\\u2029f");
  }

  @Test
  void keepsEveryOtherCharacterOutsideAsciiAsItIs() {
    String kept = "fa" + Character.toString(0xdf) + Character.toString(0x4e2d) + Character.toString(0x1F600);

    assertThat(DiagnosticsTarget.spelled(kept))
        .isEqualTo(kept);
  }

  @ParameterizedTest
  @ValueSource(ints = {0x202e, 0x202d, 0x2066, 0x2067, 0x2069, 0x200e, 0x061c, 0x200b, 0x200d, 0xfeff, 0x00ad, 0xfff9})
  void escapesEveryFormatCharacteraTargetOraMethodCarries(int format) {
    String escape = String.format("\\u%04x", format);

    assertThat(DiagnosticsTarget.spelled("http://a.example/a" + Character.toString(format) + "b"))
        .isEqualTo("http://a.example/a" + escape + "b");
    assertThat(DiagnosticsTarget.method("G" + Character.toString(format) + "T"))
        .isEqualTo("G" + escape + "T");
  }

  @ParameterizedTest
  @ValueSource(ints = {0xd800, 0xdfff, 0xe000, 0xf8ff, 0x0378, 0xfffe, 0x00a0, 0x2007, 0x3000, 0x1680})
  void escapesEverySurrogatePrivateUseUnassignedAndSpaceButTheAsciiOne(int hidden) {
    assertThat(DiagnosticsTarget.spelled("a " + Character.toString(hidden) + "b"))
        .isEqualTo("a " + String.format("\\u%04x", hidden) + "b");
  }

  @ParameterizedTest
  @ValueSource(ints = {0xe0001, 0xf0000, 0x10fffd, 0xe007f})
  void escapesaCharacterOutsideTheBasicPlaneInEightDigits(int hidden) {
    assertThat(DiagnosticsTarget.spelled("a" + Character.toString(hidden) + "1"))
        .isEqualTo("a" + String.format("\\U%08x", hidden) + "1");
  }

  @Test
  void escapesEveryDefaultIgnorableCodePointOfTheUnicodeVersionItsTableCameFrom() throws IOException {
    List<Integer> ignorable = UnicodeDefaultIgnorables.fromTheUnicodeFile();

    assertThat(ignorable)
        .hasSize(UnicodeDefaultIgnorables.TOTAL)
        .allSatisfy(codePoint -> assertThat(DiagnosticsTarget.escaped(codePoint))
            .startsWith("\\"));
  }

  @ParameterizedTest
  @ValueSource(ints = {0x0430, 0xff0e, 0x2024, 0xff1d, 0x0338, 0x20e0, 0x2800, 0x00df})
  void writesaVisibleLookalikeAsItself(int lookalike) {
    assertThat(DiagnosticsTarget.spelled("a" + Character.toString(lookalike) + "b"))
        .isEqualTo("a" + Character.toString(lookalike) + "b");
  }

  @Test
  void runsOnTheUnicodeVersionItsIgnorableTableCameFrom() {
    assertThat(Character.UnicodeBlock.forName("Garay"))
        .isNotNull();
    assertThatThrownBy(() -> Character.UnicodeBlock.forName("Sidetic"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void escapesTheBackslashSoaLiteralEscapeNeverReadsAsOne() {
    assertThat(DiagnosticsTarget.spelled("a\\x0ab"))
        .isEqualTo("a\\\\x0ab");
    assertThat(DiagnosticsTarget.spelled("a\nb"))
        .isEqualTo("a\\x0ab");
    assertThat(DiagnosticsTarget.method("G\\T"))
        .isEqualTo("G\\\\T");
  }

  @Test
  void neverCutsAnEightDigitEscapeAtTheBound() {
    String tags = Character.toString(0xe0001)
        .repeat(4);

    assertThat(DiagnosticsTarget.spelled("a".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 6) + tags))
        .isEqualTo("a".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 6) + "...");
  }

  @Test
  void neverCutsAnEscapeAtTheBound() {
    String overrides = Character.toString(0x202e)
        .repeat(4);
    String spelled = DiagnosticsTarget.spelled("a".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 6) + overrides);

    assertThat(spelled)
        .isEqualTo("a".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 6) + "...");
  }

  @Test
  void boundsaMethodAtItsOwnBoundAndSaysSo() {
    String spelled = DiagnosticsTarget.method("M".repeat(6000));

    assertThat(spelled)
        .hasSize(DiagnosticsTarget.MAXIMUM_METHOD_LENGTH)
        .endsWith("M...");
  }

  @Test
  void boundsaMethodAtThirtyTwoCharactersAndaTargetAtTwoHundred() {
    assertThat(DiagnosticsTarget.method("M".repeat(40)))
        .hasSize(32);
    assertThat(DiagnosticsTarget.spelled("p".repeat(240)))
        .hasSize(200);
  }

  @Test
  void keepsaMethodOfExactlyItsBoundUncut() {
    String bound = "M".repeat(DiagnosticsTarget.MAXIMUM_METHOD_LENGTH);

    assertThat(DiagnosticsTarget.method(bound))
        .isEqualTo(bound);
  }

  @Test
  void escapesaMethodAsaTargetIsEscaped() {
    assertThat(DiagnosticsTarget.method("GE" + Character.toString(0x85) + "T\r"))
        .isEqualTo("GE\\u0085T\\x0d");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "http://u:pw@a.example/x | http://<user info>@a.example/x",
      "http://u@a@b.example:81/x?q@r | http://<user info>@b.example:81/x?q@r",
      "//u:pw@a.example/x | //<user info>@a.example/x",
      "u:pw@a.example:443 | <user info>@a.example:443",
      "u:pw@a.example/x | <user info>@a.example/x",
      "/a@b | /a@b",
      "/a//b@c | /a//b@c",
      "http:/x@y | http:/x@y",
      "x//u@a | x//u@a",
      "h@t://a.example/x | h@t://a.example/x",
      "http://a.example/b@c | http://a.example/b@c",
      "http://a.example?u@b | http://a.example?u@b",
      "* | *"
  })
  void writesNoUserInfoaTargetCarriesAndMarksWhereItWas(String target, String written) {
    assertThat(DiagnosticsTarget.spelled(target))
        .isEqualTo(written);
  }
}
