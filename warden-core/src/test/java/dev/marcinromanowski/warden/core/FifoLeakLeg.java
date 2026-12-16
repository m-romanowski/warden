package dev.marcinromanowski.warden.core;

import java.util.Map;
import java.util.Optional;
import java.util.Set;

record FifoLeakLeg(Set<String> firstMonitorFifos, Map<String, Set<String>> sharedWithSessionB,
    Optional<PortKeeperRead> firstMonitorAfterTheKill) {
}
