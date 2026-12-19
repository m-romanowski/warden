package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.List;

record ShutdownExitLeg(String mode, boolean ended, int exit, Duration took, int keeper, List<String> reached,
    List<Integer> carriersAtTheEnd, String bindAtTheEnd, boolean directoryAtTheEnd, boolean payloadEndedAfterTheJvm,
    List<Integer> carriersAfterTheSweep, String bindAfterTheSweep, boolean directoryAfterTheSweep, String sinkThread) {
}
