package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

final class StubMacOsProcessAccess implements MacOsProcessAccess {
  static final UUID BOOT = UUID.fromString("00000000-0000-0000-0000-000000000001");
  MacOsProcessSnapshot current = new MacOsProcessSnapshot(500, 501, 2, 101, 80);
  UUID boot = BOOT;
  final List<Integer> signals = new ArrayList<>();
  final List<MacOsProcessSnapshot> signalIdentities = new ArrayList<>();
  final List<Integer> signalListings = new ArrayList<>();
  final Map<Integer, List<MacOsProcessRead>> listedAhead = new LinkedHashMap<>();
  Runnable afterListing = () -> {};
  final Map<Integer, Integer> sandboxAnswers = new HashMap<>();
  final Map<Integer, List<Integer>> sandboxAnswersAhead = new HashMap<>();
  final Map<Integer, List<Integer>> prefixesAhead = new HashMap<>();
  int sandboxQueries;
  int signatureQueries;
  int prefix = 64;
  int killError;
  int execAtQuery;
  int failAtQuery;
  int execsBeforeKill;
  boolean interruptOnKill;
  boolean childAfterKill;
  boolean outlivesKill;
  boolean omitCurrentFromListing;
  int setuidAtRead;
  int replacementAtRead;
  int rootReplacementAtRead;
  boolean currentWithoutSameUserCheck;
  RuntimeException bootFailure;
  RuntimeException listingFailure;
  RuntimeException signalFailure;
  int listings;
  private int currentReads;
  long now;

  @Override
  public UUID bootSession() {
    if (bootFailure != null) {
      throw bootFailure;
    }
    return boot;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    now += 1_000_000;
    listings++;
    if (listingFailure != null) {
      throw listingFailure;
    }
    List<Integer> listed = Stream.concat(listedAhead.keySet()
        .stream(), current == null || omitCurrentFromListing ? Stream.empty() : Stream.of(current.pid()))
        .toList();
    afterListing.run();
    return listed;
  }

  @Override
  public MacOsProcessRead read(int pid) {
    now += 1_000_000;
    List<MacOsProcessRead> answers = listedAhead.get(pid);
    if (answers != null) {
      return answers.size() > 1 ? answers.removeFirst() : answers.getFirst();
    }
    if (current == null || current.pid() != pid) {
      return MacOsProcessRead.gone();
    }
    currentReads++;
    if (currentReads == setuidAtRead) {
      current = new MacOsProcessSnapshot(current.pid(), 0, current.state(), current.uniqueId(), current.version());
      currentWithoutSameUserCheck = true;
    }
    if (currentReads == replacementAtRead) {
      current = new MacOsProcessSnapshot(current.pid(), current.uid(), 2, current.uniqueId() + 1, current.version() + 1);
      prefix = 0;
    }
    if (currentReads == rootReplacementAtRead) {
      current = new MacOsProcessSnapshot(current.pid(), 0, 2, current.uniqueId() + 1, current.version() + 1);
      currentWithoutSameUserCheck = true;
    }
    return currentWithoutSameUserCheck ? readWithoutSameUserCheck(current) : MacOsProcessRead.answered(current);
  }

  static MacOsProcessRead readWithoutSameUserCheck(MacOsProcessSnapshot identity) {
    return MacOsProcessRead.withoutSameUserCheck(identity,
        "Cannot read macOS process identity pid=" + identity.pid() + " bytes=0 errno=1");
  }

  @Override
  public int sandboxed(int pid) {
    sandboxQueries++;
    List<Integer> answers = sandboxAnswersAhead.get(pid);
    if (answers != null) {
      return answers.size() > 1 ? answers.removeFirst() : answers.getFirst();
    }
    return sandboxAnswers.getOrDefault(pid, 1);
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    signatureQueries++;
    if (signatureQueries == failAtQuery) {
      throw new IllegalStateException("inspection refused");
    }
    if (signatureQueries == execAtQuery) {
      exec();
    }
    List<Integer> answers = prefixesAhead.get(pid);
    if (answers != null) {
      return answers.size() > 1 ? answers.removeFirst() : answers.getFirst();
    }
    return prefix;
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    if (signalFailure != null) {
      throw signalFailure;
    }
    signals.add(signal);
    signalIdentities.add(identity);
    signalListings.add(listings);
    if (interruptOnKill) {
      Thread.currentThread()
          .interrupt();
    }
    if (current != null && execsBeforeKill > 0) {
      execsBeforeKill--;
      exec();
    }
    if (current == null || identity.pid() != current.pid() || identity.version() != current.version()) {
      return 3;
    }
    if (killError != 0) {
      return killError;
    }
    if (outlivesKill) {
      return 0;
    }
    current = new MacOsProcessSnapshot(current.pid(), current.uid(), 5, current.uniqueId(), current.version());
    if (childAfterKill) {
      childAfterKill = false;
      current = new MacOsProcessSnapshot(501, 501, 2, 102, 81);
    }
    return 0;
  }

  private void exec() {
    current = new MacOsProcessSnapshot(current.pid(), current.uid(), current.state(), current.uniqueId(), current.version() + 1);
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    throw new IllegalStateException("these rows list no descendants");
  }
}
