package dev.marcinromanowski.warden.core;

import java.time.Duration;

record SetupStop(String signal, SetupStopTrigger when, SetupStopScope scope, Duration held, Duration bound,
    Duration privileged, int mounts) {
}
