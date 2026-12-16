package dev.marcinromanowski.warden.core;

import java.util.List;

record HaltedCloseLeg(String mode, int exit, String halted, int keeper, boolean payloadAliveBeforeTheGo,
    boolean directoryBeforeTheSweep, String bindBeforeTheSweep, List<Integer> carriersBeforeTheSweep,
    List<Integer> carriersAfterTheSweep, String bindAfterTheSweep, boolean directoryAfterTheSweep,
    boolean payloadAliveAfterTheSweep) {
}
