package dev.marcinromanowski.warden.core;

interface InitPidfds {

  InitPidfd open(long pid, LineSink diagnostics);
}
