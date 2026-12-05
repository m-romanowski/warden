package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

final class RuledCandidateReport implements CandidateReport {

  private final AddressRules rules;
  private final Consumer<String> diagnostics;

  RuledCandidateReport(AddressRules rules, Consumer<String> diagnostics) {
    this.rules = Preconditions.nonNull(rules, "rules");
    this.diagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
  }

  @Override
  public void refuseWhenaRuleDenies(int port, List<InetAddress> classChecked) {
    Optional<InetAddress> denied = rules.firstDenied(classChecked, port);
    if (denied.isPresent()) {
      throw new AddressRuleRefusal(denied.get());
    }
  }

  @Override
  public void dropped(String host, InetAddress candidate, String reason) {
    diagnostics.accept("resolved " + host + " dropped " + candidate.getHostAddress() + " " + reason);
  }
}
