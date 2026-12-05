package dev.marcinromanowski.warden.core;

record ChildAttempt(String prefix, String target, String exit, String code, double connectSeconds) {

  boolean answered() {
    return "0".equals(exit) && connectSeconds > 0;
  }

  boolean dropped() {
    return EveryAddressAttempts.CURL_TIMED_OUT.equals(exit) && "000".equals(code) && connectSeconds == 0;
  }

  boolean neverConnected() {
    return !"0".equals(exit) && connectSeconds == 0;
  }
}
