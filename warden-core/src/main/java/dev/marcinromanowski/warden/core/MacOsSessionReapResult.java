package dev.marcinromanowski.warden.core;

record MacOsSessionReapResult(int scans, int killed, int mismatches, int signatureRecoveries) {
  MacOsSessionReapResult(int scans, int killed, int mismatches) {
    this(scans, killed, mismatches, 0);
  }
}
