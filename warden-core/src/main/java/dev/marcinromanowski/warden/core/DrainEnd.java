package dev.marcinromanowski.warden.core;

enum DrainEnd {
  TIME_BOUND,
  BYTE_BOUND,
  CLIENT_ENDED,
  IDLE_TIMEOUT,
  READ_FAILED,
  NO_TIMER
}
