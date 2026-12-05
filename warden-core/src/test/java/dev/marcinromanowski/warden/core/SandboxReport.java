package dev.marcinromanowski.warden.core;

record SandboxReport(String process, long pid, String verdict, String operation, String target) {

  boolean allowed() {
    return verdict.equals("allow");
  }

  boolean isServiceUse() {
    return operation.equals("mach-lookup") || operation.equals("iokit-open");
  }
}
