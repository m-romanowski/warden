package dev.marcinromanowski.warden.core;

import java.util.List;

record KilledEmbeddedProbe(List<String> leftAfterTheKill, List<String> leftAfterTheSweep, List<String> wrong) {
}
