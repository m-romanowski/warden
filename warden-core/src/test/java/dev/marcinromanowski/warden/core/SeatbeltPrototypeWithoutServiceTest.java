package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class SeatbeltPrototypeWithoutServiceTest {

  @AfterEach
  void restore() {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withoutService = null;
  }

  @Test
  void dropsExactlyTheNamedServicesAndKeepsTheRest() {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    for (String dropped : SeatbeltServicePayloadTlsTest.DROPPED) {
      SeatbeltProfileGenerator.withoutService = dropped;
      String profile = SeatbeltProfileGenerator.generate(List.of(), 4242, Optional.empty());
      List<String> names = List.of(dropped.split(","));
      for (String service : SeatbeltServicePayloadTlsTest.PROTOTYPE_SERVICES) {
        if (names.contains(service)) {
          assertThat(profile).doesNotContain("\"" + service + "\"");
        } else {
          assertThat(profile).contains("(global-name \"" + service + "\")");
        }
      }
      assertThat(profile).contains("(allow mach-lookup (global-name ");
    }
  }

  @Test
  void finalAllowlistContainsOnlyLibinfo() {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withoutService = SeatbeltServicePayloadTlsTest.FINAL_DROPPED;
    String profile = SeatbeltProfileGenerator.generate(List.of(), 4242, Optional.empty());

    assertThat(profile)
        .contains("(global-name \"com.apple.system.opendirectoryd.libinfo\")")
        .doesNotContain(
            "com.apple.logd",
            "com.apple.system.notification_center",
            "com.apple.cfprefsd.daemon",
            "com.apple.cfprefsd.agent",
            "com.apple.SystemConfiguration.configd",
            "com.apple.system.opendirectoryd.membership",
            "com.apple.FSEvents",
            "com.apple.trustd.agent",
            "com.apple.SecurityServer");
  }
}
