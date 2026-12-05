package dev.marcinromanowski.warden.core;

import java.util.List;

record ResolverGuardScan(List<String> sites, boolean readTheSettings, List<String> delegations) {
}
