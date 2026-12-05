package dev.marcinromanowski.warden.core;

import java.util.Optional;

record BoundInitRead(CapturedStat stat, boolean namesInit, Optional<String> label, String labelFailure) {
}
