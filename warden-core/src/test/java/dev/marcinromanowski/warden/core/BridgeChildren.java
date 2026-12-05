package dev.marcinromanowski.warden.core;

import java.util.List;

record BridgeChildren(String past, long base, long during, long after, long endedMillis, List<String> bridge) {
}
