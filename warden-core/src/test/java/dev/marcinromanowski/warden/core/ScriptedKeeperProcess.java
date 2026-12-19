package dev.marcinromanowski.warden.core;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

final class ScriptedKeeperProcess {

  final int pid;
  int uid = ScriptedPortKeeperKernel.UID;
  long uniqueId;
  int version = 1;
  int ppid;
  int pgid;
  int status = 2;
  int sandboxed;
  String executable = MacOsPortKeeper.PERL;
  Optional<List<String>> arguments = Optional.empty();
  final Map<Integer, ScriptedKeeperDescriptor> descriptors = new LinkedHashMap<>();
  final Deque<MacOsPortKeeperToken> reads = new ArrayDeque<>();
  boolean exited;
  int exitStatus;
  boolean survivesKill;
  int readRefusal;
  int readRefusalBytes;
  int readsBeforeRefusal;
  int signalRefusal;
  boolean unlisted;
  boolean gone;
  Consumer<ScriptedKeeperProcess> onKill = _ -> {};

  ScriptedKeeperProcess(int pid, int ppid, int pgid) {
    this.pid = pid;
    this.uniqueId = 90_000L + pid;
    this.ppid = ppid;
    this.pgid = pgid;
  }

  MacOsPortKeeperToken token() {
    return new MacOsPortKeeperToken(pid, uid, uniqueId, version, ppid, pgid);
  }

  MacOsPortKeeperToken read() {
    return reads.isEmpty() ? token() : reads.poll();
  }
}
