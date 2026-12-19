package dev.marcinromanowski.warden.core;

import java.util.List;

record GuardWindow(String listening, boolean goneWithinTheGuardsLimit, String peerAfterTheLimit, List<String> lines,
    List<String> leftAfterTheConfirmingClose) {
}
