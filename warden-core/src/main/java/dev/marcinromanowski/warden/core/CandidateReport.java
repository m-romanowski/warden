package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;

interface CandidateReport {

  String CONTEXT_KEY = "warden.candidateReport";

  void refuseWhenaRuleDenies(int port, List<InetAddress> classChecked);

  void dropped(String host, InetAddress candidate, String reason);
}
