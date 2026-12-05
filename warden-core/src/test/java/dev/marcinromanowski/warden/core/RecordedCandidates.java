package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

final class RecordedCandidates implements CandidateReport {

  private final List<String> drops = new CopyOnWriteArrayList<>();
  private final List<String> reasons = new CopyOnWriteArrayList<>();

  static Map<String, Object> context() {
    return Map.of(CONTEXT_KEY, new RecordedCandidates());
  }

  @Override
  public void refuseWhenaRuleDenies(int port, List<InetAddress> classChecked) {
  }

  @Override
  public void dropped(String host, InetAddress candidate, String reason) {
    drops.add(host + " " + candidate.getHostAddress() + " " + reason);
    reasons.add(reason);
  }

  List<String> drops() {
    return List.copyOf(drops);
  }

  List<String> reasons() {
    return List.copyOf(reasons);
  }
}
