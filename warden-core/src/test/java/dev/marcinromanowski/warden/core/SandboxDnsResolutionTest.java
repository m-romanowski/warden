package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.CanonicalHost;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.HexFormat;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxDnsResolutionTest {

  @ParameterizedTest
  @CsvSource({"1572394766, 93.184.215.14", "93.184.55310, 93.184.216.14", "[::ffff:93.184.215.14], 93.184.215.14"})
  void readsNumericSpellingAsTheAddressTheCanonicalSpellingNames(String spelling, String address) {
    CanonicalHost host = CanonicalHost.of(spelling);

    assertThat(SandboxDnsResolution.resolveAndValidate(host, InetAddress::getAllByName)
        .getFirst()
        .getHostAddress())
        .isEqualTo(address)
        .isEqualTo(host.text());
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "::7f00:1", "::a00:1", "::c0a8:101", "::a9fe:a9fe", "::6440:1", "64:ff9b::7f00:1", "64:ff9b::a00:1",
      "64:ff9b::c0a8:101", "64:ff9b::a9fe:a9fe", "64:ff9b::6440:1", "64:ff9b::c612:1", "2002:7f00:1::",
      "2002:a00:1::1", "2002:c0a8:101::", "2002:a9fe:a9fe::", "2001:0:5db8:d70e::80ff:fffe",
      "2001:0:5db8:d70e::f5ff:fffe", "2001:0:a00:1::a247:28f1", "2001:0:7f00:1::a247:28f1"
  })
  void refusesIpv6AddressThatEmbedsPrivateOrLocalIpv4Address(String spelling) {
    CanonicalHost host = CanonicalHost.of(spelling);

    assertThatThrownBy(() -> SandboxDnsResolution.resolveAndValidate(host, InetAddress::getAllByName))
        .isInstanceOf(SecurityException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "64:ff9b::5db8:d70e", "::5db8:d70e", "2001:db8::7f00:1", "2002:5db8:d70e::", "2001:0:5db8:d70e::a247:28f1",
      "2001:1:7f00:1::80ff:fffe", "64:ff9b:2::5db8:d70e", "64:ff9b:0:1::5db8:d70e", "64:ff9a:1::5db8:d70e"
  })
  void resolvesAnIpv6AddressThatEmbedsNoPrivateOrLocalIpv4Address(String spelling) {
    CanonicalHost host = CanonicalHost.of(spelling);

    assertThat(SandboxDnsResolution.resolveAndValidate(host, InetAddress::getAllByName)
        .getFirst()
        .getHostAddress())
        .isEqualTo(host.text());
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "64:ff9b:1::", "64:ff9b:1:5db8:d70e::", "64:ff9b:1:5d:b8d7:e::", "64:ff9b:1:0:5db8:d7:e00:0",
      "64:ff9b:1::5db8:d70e", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "64:ff9b:1:a00:1::", "64:ff9b:1::a00:1"
  })
  void refusesEveryAddressUnderTheLocalUseNat64Prefix(String spelling) {
    CanonicalHost host = CanonicalHost.of(spelling);

    assertThatThrownBy(() -> SandboxDnsResolution.resolveAndValidate(host, InetAddress::getAllByName))
        .isInstanceOf(SecurityException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"00000000000000000000ffff7f000001", "00000000000000000000ffff0a000001"})
  void refusesAnIpv6AddressObjectThatMapsaPrivateOrLocalIpv4Address(String hex) throws Exception {
    InetAddress mapped = Inet6Address.getByAddress(null, HexFormat.of()
        .parseHex(hex), -1);

    assertThat(SandboxDnsResolution.isPrivateOrLocal(mapped))
        .isTrue();
  }

  @ParameterizedTest
  @CsvSource({
      "64:ff9b::c000:201, 192.0.2.1", "::c000:201, 192.0.2.1", "2002:c000:201::1, 192.0.2.1",
      "2001:0:c633:6407::3fff:fdfe, 192.0.2.1", "2001:0:c633:6407::3fff:fdfe, 198.51.100.7"
  })
  void readsTheIpv4AddressAnIpv6AddressEmbedsAsTheSameAddressBothWays(String ipv6, String ipv4) {
    InetAddress embedding = InetAddress.ofLiteral(ipv6);
    InetAddress embedded = InetAddress.ofLiteral(ipv4);

    assertThat(SandboxDnsResolution.sameIpv4Address(embedding, embedded))
        .isTrue();
    assertThat(SandboxDnsResolution.sameIpv4Address(embedded, embedding))
        .isTrue();
  }

  @ParameterizedTest
  @CsvSource({
      "64:ff9b::c000:202, 192.0.2.1", "64:ff9b:1::c000:201, 192.0.2.1", "2001:db8::c000:201, 192.0.2.1",
      "192.0.2.1, 192.0.2.1", "64:ff9b::c000:201, 64:ff9b::c000:201", "192.0.2.2, 192.0.2.1"
  })
  void readsNoOtherPairAsTheSameIpv4Address(String first, String second) {
    assertThat(SandboxDnsResolution.sameIpv4Address(InetAddress.ofLiteral(first), InetAddress.ofLiteral(second)))
        .isFalse();
  }
}
