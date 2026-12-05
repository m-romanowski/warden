package dev.marcinromanowski.warden.core;

record CaptureWait(long bound, long ceiling, InterruptRecord interrupts, PollBackOff pauses, SampledClock clock) {
}
