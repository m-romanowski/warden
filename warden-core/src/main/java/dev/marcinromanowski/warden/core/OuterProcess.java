package dev.marcinromanowski.warden.core;

record OuterProcess(Process process, BackendExit exit) {

  static OuterProcess of(Process process) {
    return new OuterProcess(process, BackendExit.of(process));
  }
}
