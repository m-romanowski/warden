package dev.marcinromanowski.warden.core;

interface MacOsPayloadEnd {

  void stop(StopMode mode, long deadlineNanos);

  EndProof forceEnd(long deadlineNanos);

  EndProof confirm(long deadlineNanos);

  boolean ended();
}
