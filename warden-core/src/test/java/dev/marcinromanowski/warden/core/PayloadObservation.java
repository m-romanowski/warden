package dev.marcinromanowski.warden.core;

import java.util.Optional;

record PayloadObservation<T>(String payloadOutput, Optional<T> value) {
}
