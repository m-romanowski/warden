package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class NumericHostSpellingGlibcTest {

  private static final String PERL_SOCKET = "-MSocket=:addrinfo,AF_INET,SOCK_STREAM,inet_ntoa,unpack_sockaddr_in";
  private static final String NUMERIC_ONLY = "my ($error, @found) = getaddrinfo($ARGV[0], '', {flags => AI_NUMERICHOST, family => AF_INET,"
      + " socktype => SOCK_STREAM}); print map { inet_ntoa((unpack_sockaddr_in($_->{addr}))[1]) . \"\\n\" } @found unless $error;";

  @ParameterizedTest
  @CsvSource({
      "5867362062, none, refused",
      "0x15db8d70e, none, refused",
      "0x5db8d70e, 93.184.215.14, refused",
      "93.184.215.014, 93.184.215.12, refused",
      "0135.0270.0327.016, 93.184.215.14, refused",
      "93.184.0xd70e, 93.184.215.14, refused",
      "0x5d.0xb8.0xd7.0x0e, 93.184.215.14, refused",
      "0x7f000001, 127.0.0.1, refused",
      "00093.184.215.14, none, refused",
      "1.2.3.4.5, none, refused",
      "93.184.215.14., none, refused",
      "1572394766, 93.184.215.14, 93.184.215.14",
      "93.184.55310, 93.184.216.14, 93.184.216.14",
      "127.1, 127.0.0.1, 127.0.0.1",
      "0, 0.0.0.0, 0.0.0.0"
  })
  void acceptsNumericSpellingOnlyWhereGlibcReadsTheSameAddress(String spelling, String glibc, String canonical)
      throws IOException {
    assertThat(glibcAddress(spelling))
        .isEqualTo(glibc);
    assertThat(canonicalText(spelling))
        .isEqualTo(canonical);
  }

  private static String glibcAddress(String spelling) throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/perl", PERL_SOCKET, "-e", NUMERIC_ONLY, spelling));
    String addresses = result.output()
        .lines()
        .distinct()
        .collect(Collectors.joining(","));
    return addresses.isEmpty() ? "none" : addresses;
  }

  private static String canonicalText(String spelling) {
    try {
      return Optional.of(CanonicalHost.of(spelling))
          .map(CanonicalHost::text)
          .orElseThrow();
    } catch (IllegalArgumentException refused) {
      return "refused";
    }
  }
}
