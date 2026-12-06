package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;

interface MacOsProcessAccess {
  UUID bootSession();

  List<Integer> ownUserProcesses();

  MacOsProcessSnapshot identity(int pid);

  int sandboxed(int pid);

  int matchingPrefix(int pid, MacOsSessionSignature signature);

  int signal(MacOsProcessSnapshot identity, int signal);
}
