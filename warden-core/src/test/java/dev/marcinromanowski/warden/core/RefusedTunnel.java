package dev.marcinromanowski.warden.core;

record RefusedTunnel(String head, String rest, long endedAfterMillis, int stillOpen) {

  String response() {
    return head + rest;
  }
}
