package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;

interface MacOsProcessAccess {
  UUID bootSession();

  List<Integer> ownUserProcesses();

  MacOsProcessRead read(int pid);

  default MacOsProcessSnapshot identity(int pid) {
    return read(pid)
        .sameUserIdentity();
  }

  int sandboxed(int pid);

  int matchingPrefix(int pid, MacOsSessionSignature signature);

  int signal(MacOsProcessSnapshot identity, int signal);

  List<ProcessHandle> descendants(int pid);
}
