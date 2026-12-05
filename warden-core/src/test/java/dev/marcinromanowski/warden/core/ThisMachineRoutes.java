package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

final class ThisMachineRoutes {

  private ThisMachineRoutes() {
  }

  static Optional<String> dropReason(InetAddress address) {
    RecordedCandidates report = new RecordedCandidates();
    try {
      OwnAddressCheck check = new OwnAddressCheck(OwnAddressSources.ofThisMachine());
      check.routedCandidates("probe.example", List.of(address), 443, report);
      return Optional.empty();
    } catch (OwnAddressCheckRefusal refusal) {
      if (report.reasons()
          .isEmpty()) {
        throw refusal;
      }
      return Optional.of(report.reasons()
          .getFirst());
    }
  }
}
