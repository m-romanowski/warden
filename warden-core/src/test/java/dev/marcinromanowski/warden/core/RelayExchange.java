package dev.marcinromanowski.warden.core;

record RelayExchange(String label, RelayOutcome outcome, int bytes, long startedMillis, long tookMillis) {

  String row() {
    return label + " " + outcome + " bytes=" + bytes + " at=" + startedMillis + "ms took=" + tookMillis + "ms";
  }
}
