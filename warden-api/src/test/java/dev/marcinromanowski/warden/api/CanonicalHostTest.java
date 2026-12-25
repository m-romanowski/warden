package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.regex.Pattern;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class CanonicalHostTest {

  private static final Pattern CODE_POINT = Pattern.compile("\\{([0-9a-f]+)}");

  @ParameterizedTest
  @ValueSource(strings = {
      "denied.example", "denied.example.", "DENIED.EXAMPLE.", "DENIED.example", "ALLOWED.Example.", "allowed.example",
      "a.EXAMPLE.com.", "Example.Com", "EXAMPLE.com", "example.COM", "example.com", "a.b.example.com", "localhost",
      "rebind.example", "upstream.example", "C-Node.Example", "c-node.example", "xn--80ak6aa92e.com",
      "notexample.com", "example.com.evil.net", "EXAMPLE.COM.evil", "denied.example.evil", "93.184.215.14",
      "1572394766", "93.184.55310", "127.1", "0", "192.0.2.7", "127.0.0.1", "[::1]", "bücher.example",
      "xn--bcher-kva.example", "MÜNCHEN.de", "under_score.example", "foo.127.1", "foo.1.2", "1.2.example",
      "[2001:db8::bad]", "[2001:db8:0:0:0:0:0:bad]", "[2001:db8::0:bad]", "2001:db8::bad", "2001:db8::0:bad",
      "[2001:DB8::BAD]", "[2001:db8::7]", "2001:db8::1", "[2001:db8::1]", "[::ffff:192.0.2.1]", "r3---sn-ab.example"
  })
  void readsItsOwnSpellingsAsTheSameHost(String spelling) {
    CanonicalHost host = CanonicalHost.of(spelling);

    assertThat(CanonicalHost.of(host.text()))
        .isEqualTo(host)
        .extracting(CanonicalHost::text)
        .isEqualTo(host.text());
    assertThat(CanonicalHost.of(host.uriHost()))
        .isEqualTo(host);
  }

  @ParameterizedTest
  @CsvSource({
      "DENIED.EXAMPLE., denied.example, denied.example",
      "1572394766, 93.184.215.14, 93.184.215.14",
      "93.184.55310, 93.184.216.14, 93.184.216.14",
      "127.1, 127.0.0.1, 127.0.0.1",
      "bücher.example, xn--bcher-kva.example, xn--bcher-kva.example",
      "MÜNCHEN.DE., xn--mnchen-3ya.de, xn--mnchen-3ya.de",
      "foo.127.1, foo.127.1, foo.127.1",
      "[2001:DB8::0:BAD], 2001:db8:0:0:0:0:0:bad, [2001:db8:0:0:0:0:0:bad]",
      "2001:db8::bad, 2001:db8:0:0:0:0:0:bad, [2001:db8:0:0:0:0:0:bad]",
      "[::ffff:192.0.2.1], 192.0.2.1, 192.0.2.1"
  })
  void spellsEveryFormOfOneHostTheSameWay(String spelling, String text, String uriHost) {
    CanonicalHost host = CanonicalHost.of(spelling);

    assertThat(host.text())
        .isEqualTo(text);
    assertThat(host.uriHost())
        .isEqualTo(uriHost);
  }

  @ParameterizedTest
  @CsvSource({
      "İstanbul.example, xn--istanbul-o0e.example",
      "ΟΔΟΣ.example, xn--pxavbq.example",
      "οδος.example, xn--pxavbm.example",
      "ＦＡß.example, xn--fa-hia.example",
      "FAẞ.example, xn--fa-hia.example",
      "faß.example, xn--fa-hia.example",
      "bü{00ad}cher.example, xn--bcher-kva.example",
      "bücher。example, xn--bcher-kva.example",
      "ශ්{200d}රී.example, xn--10cl1a0b660p.example",
      "क्{200c}ष.example, xn--11b2ezcs70k.example",
      "ex１２３.example, ex123.example",
      "a{115f}b.example, ab.example",
      "a{1160}b.example, ab.example",
      "a{17b4}b.example, ab.example",
      "a{17b5}b.example, ab.example",
      "a{3164}b.example, ab.example",
      "a{ffa0}b.example, ab.example",
      "❤{fe0f}.example, xn--qei.example",
      "XN--FA-HIA.example, xn--fa-hia.example",
      "１９８.５１.１００.８, 198.51.100.8",
      "１９８。５１。１００。８, 198.51.100.8"
  })
  void spellsaHostAsUts46NonTransitionalProcessingDoes(String spelling, String text) {
    assertThat(CanonicalHost.of(spelled(spelling))
        .text())
        .isEqualTo(text);
  }

  @ParameterizedTest
  @CsvSource({"foo.127.1, false", "127.1, true", "[2001:db8::1], true", "bücher.example, false", "1572394766, true",
      "１９８.５１.１００.８, true", "ex１２３.example, false"})
  void tellsAddressLiteralFromName(String spelling, boolean addressLiteral) {
    assertThat(CanonicalHost.of(spelling)
        .isAddressLiteral())
        .isEqualTo(addressLiteral);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "denied.example..", "DENIED.example..", "denied.example...", "example.com..", "93.184.215.14..",
      "192.0.2.1..", "localhost..", ".", "..", ".example", "a..b", "[2001:db8::bad%1]", "[2001:db8::bad%en0]",
      "2001:db8::bad%1", "[2001:db8::bad%251]", "[192.0.2.1]", "[a.example]", "[", "]", "[]", "a[b", "a]b",
      "[2001:db8::bad", "2001:db8::bad]", "2001:db8::zz", " ", "5867362062", "0x15db8d70e", "0x5db8d70e",
      "93.184.215.014", "0135.0270.0327.016", "93.184.0xd70e", "0x5d.0xb8.0xd7.0x0e", "00093.184.215.14",
      "1.2.3.4.5", "93.184.215.14.", "0x7f000001", "a b.example", "a\tb", "den*ied.example", "a/b", "a!b.example",
      "-a.example", "a-.example", "xn--9.example", "xn--a-9.example", "xn--99999999999.example", "xn--a.example",
      "a{200d}b.example", "９３.１８４.２１５.０１４", "［::1］", "a：b.example", "a％b.example", "a{5d0}b.example",
      "：：１", "２００１：ｄｂ８：：１", "0X5DB8D70E", "0X7F.1", "0X7F000001"
  })
  void refusesSpellingThatNamesNoHostItCanRead(String spelling) {
    assertThatThrownBy(() -> CanonicalHost.of(spelled(spelling)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @CsvSource({"a.invalid, true", "A.INVALID., true", "invalid, true", "ａ.ｉｎｖａｌｉｄ, true", "s.broker.invalid, true",
      "invalid.example, false", "xinvalid, false", "localhost, false", "x.test, false", "example, false", "x.example, false",
      "192.0.2.7, false", "[2001:db8::1], false"})
  void tellsTheReservedInvalidNameAndEveryNameUnderItFromEveryOtherHost(String spelling, boolean inInvalidDomain) {
    assertThat(CanonicalHost.of(spelling)
        .inInvalidDomain())
        .isEqualTo(inInvalidDomain);
  }

  private static String spelled(String spelling) {
    return CODE_POINT.matcher(spelling)
        .replaceAll(codePoint -> Character.toString(Integer.parseInt(codePoint.group(1), 16)));
  }
}
