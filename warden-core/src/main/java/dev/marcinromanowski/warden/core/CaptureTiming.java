package dev.marcinromanowski.warden.core;

import java.util.function.LongSupplier;
import java.util.function.Supplier;

record CaptureTiming(LongSupplier time, Supplier<PollBackOff> pauses) {
}
