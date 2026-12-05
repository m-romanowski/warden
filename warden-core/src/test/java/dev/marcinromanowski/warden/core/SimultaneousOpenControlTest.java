package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Path;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

@EnabledOnOs(OS.MAC)
class SimultaneousOpenControlTest {

  @ParameterizedTest
  @CsvSource({
      "IPV6_WILDCARD, true, false", "IPV6_WILDCARD, false, true", "IPV6_WILDCARD, true, true",
      "MAPPED_IPV4_WILDCARD, true, false", "MAPPED_IPV4_WILDCARD, false, true", "MAPPED_IPV4_WILDCARD, true, true"
  })
  void completesaPendingConnectToaPortHeldWithoutListeningWhenaSocketBesideItDialsBack(SimultaneousOpenRoute route,
      boolean reuseAddress, boolean reusePort, @TempDir Path directory) throws IOException {
    assertThat(SimultaneousOpens.hostOnlyControl(directory, route, reuseAddress, reusePort))
        .isEqualTo(SimultaneousOpens.COMPLETED);
  }

  @ParameterizedTest
  @EnumSource(SimultaneousOpenRoute.class)
  void bindsNothingBesideaHeldPortWithoutaReuseOption(SimultaneousOpenRoute route, @TempDir Path directory) throws IOException {
    assertThat(SimultaneousOpens.hostOnlyControl(directory, route, false, false))
        .startsWith("dial bind refused ")
        .endsWith(", pending pending");
  }

  @ParameterizedTest
  @CsvSource({
      "IPV6_WILDCARD, false, false", "IPV6_WILDCARD, true, false", "IPV6_WILDCARD, false, true", "IPV6_WILDCARD, true, true",
      "MAPPED_IPV4_WILDCARD, false, false", "MAPPED_IPV4_WILDCARD, true, false", "MAPPED_IPV4_WILDCARD, false, true",
      "MAPPED_IPV4_WILDCARD, true, true"
  })
  void leavesaPendingConnectToTheProxysHeldAddressUnansweredWhateverReuseTheSocketBesideItSets(SimultaneousOpenRoute route,
      boolean reuseAddress, boolean reusePort, @TempDir Path directory) throws IOException {
    String control = SimultaneousOpens.hostOnlyControl(directory, route, true, false);
    String product = SimultaneousOpens.unsandboxedClientAtTheProductsHold(directory, route, reuseAddress, reusePort);
    System.out.println("SIMULTANEOUS-OPEN-HOST " + route + " SO_REUSEADDR=" + reuseAddress + " SO_REUSEPORT=" + reusePort
        + " control " + control + ", at the proxy's hold " + product);

    assertThat(control)
        .isEqualTo(SimultaneousOpens.COMPLETED);
    assertThat(product)
        .startsWith("dial bind refused ")
        .endsWith(", pending pending");
  }
}
