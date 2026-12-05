package dev.marcinromanowski.warden.core;

enum ClientLeaving {
  STAYS,
  RESETS_AT_ONCE,
  RESETS_BEFORE_ITS_ANSWER,
  RESETS_AFTER_ITS_ANSWER_WAS_WRITTEN
}
