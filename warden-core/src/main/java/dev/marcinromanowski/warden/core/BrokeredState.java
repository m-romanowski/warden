package dev.marcinromanowski.warden.core;

enum BrokeredState {
  WAITING,
  UPLOADING,
  HEAD,
  TIMED_OUT,
  FAILED,
  TOO_LARGE,
  UPLOAD_IDLE,
  GONE,
  CLOSED,
  DONE,
  CUT
}
