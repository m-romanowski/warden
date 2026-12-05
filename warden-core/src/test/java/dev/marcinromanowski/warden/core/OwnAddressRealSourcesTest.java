package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

class OwnAddressRealSourcesTest {

  private static final InetAddress DOCUMENTATION = InetAddress.ofLiteral("192.0.2.1");

  @Test
  @EnabledOnOs(OS.MAC)
  void refusesTheMachinesOwnEn0AddressAndPassesaDocumentationAddressOnMacOs() throws SocketException {
    InetAddress own = firstIpv4Of(NetworkInterface.getByName("en0"));

    List<String> outcomes = outcomes(own);

    assertThat(outcomes)
        .containsExactly("own-address " + own.getHostAddress(), "passes", "starts");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void refusesTheMachinesOwnAddressAndPassesaDocumentationAddressOnLinux() throws SocketException {
    InetAddress own = NetworkInterface.networkInterfaces()
        .filter(network -> !network.getName()
            .equals("lo"))
        .flatMap(NetworkInterface::inetAddresses)
        .filter(Inet4Address.class::isInstance)
        .findFirst()
        .orElseThrow();

    List<String> outcomes = outcomes(own);

    assertThat(outcomes)
        .containsExactly("own-address " + own.getHostAddress(), "passes", "starts");
  }

  private static List<String> outcomes(InetAddress own) {
    OwnAddressCheck check = new OwnAddressCheck(OwnAddressSources.ofThisMachine());
    Throwable start = catchThrowable(check::requireWorkingBeforeTheProxyStarts);
    return List.of(outcome(check, own), outcome(check, DOCUMENTATION), start == null ? "starts" : start.toString());
  }

  private static String outcome(OwnAddressCheck check, InetAddress candidate) {
    RecordedCandidates report = new RecordedCandidates();
    try {
      check.routedCandidates("real.example", List.of(candidate), 443, report);
      return "passes";
    } catch (OwnAddressCheckRefusal refusal) {
      return report.reasons()
          .isEmpty() ? refusal.reasonAndAddress() : "dropped " + String.join(" ", report.reasons());
    }
  }

  private static InetAddress firstIpv4Of(NetworkInterface network) {
    return network.inetAddresses()
        .filter(Inet4Address.class::isInstance)
        .findFirst()
        .orElseThrow();
  }
}
