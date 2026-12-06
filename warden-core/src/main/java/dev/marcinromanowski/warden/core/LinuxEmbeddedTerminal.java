package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.List;
import java.util.function.LongFunction;
import java.util.function.Supplier;

final class LinuxEmbeddedTerminal {
  private final LinuxProcState root;
  private final LongFunction<LinuxProcState> read;
  private final Supplier<List<LinuxProcState>> snapshot;
  private final LongFunction<TerminalGroupSignal> retain;

  LinuxEmbeddedTerminal(long pid) {
    this(pid, LinuxProcStates::read, LinuxProcStates::snapshot, LinuxNativeTerminalGroup::open);
  }

  LinuxEmbeddedTerminal(long pid, LongFunction<LinuxProcState> read, Supplier<List<LinuxProcState>> snapshot,
      LongFunction<TerminalGroupSignal> retain) {
    if (pid <= 1 || pid == ProcessHandle.current()
        .pid()) {
      throw new SandboxEstablishmentException("Embedded terminal payload cannot be the launcher JVM or init");
    }
    this.read = read;
    this.snapshot = snapshot;
    this.retain = retain;
    root = read.apply(pid);
    if (root == null || root.pid() != pid || root.group() != pid || root.session() != pid || (!root.exited() && root.foreground() <= 1)) {
      throw new SandboxEstablishmentException("Embedded PTY backend must retain a controlling-terminal session/group leader");
    }
  }

  void verifyCapability() {
    try (TerminalGroupSignal signal = retain.apply(root.pid())) {
      root();
      signal.verify();
    }
  }

  boolean exited() {
    try {
      LinuxProcState observed = read.apply(root.pid());
      return observed == null || (observed.pid() == root.pid() && observed.birth() == root.birth() && observed.exited());
    } catch (RuntimeException failure) {
      return false;
    }
  }

  EmbeddedTerminalState state() {
    try {
      if (exited()) {
        return EmbeddedTerminalState.EXITED;
      }
      LinuxProcState observed = root();
      if (observed.exited()) {
        return EmbeddedTerminalState.EXITED;
      }
      List<LinuxProcState> members = snapshot.get()
          .stream()
          .filter(member -> member.session() == root.pid() && member.group() == observed.foreground())
          .toList();
      LinuxProcState after = root();
      if (after.foreground() != observed.foreground() || members.isEmpty()) {
        return EmbeddedTerminalState.UNAVAILABLE;
      }
      return members.stream()
          .anyMatch(LinuxProcState::stopped) ? EmbeddedTerminalState.STOPPED : EmbeddedTerminalState.RUNNING;
    } catch (RuntimeException failure) {
      return EmbeddedTerminalState.UNAVAILABLE;
    }
  }

  void resume() {
    LinuxProcState observed = root();
    LinuxProcState leader = read.apply(observed.foreground());
    if (leader == null || leader.pid() <= 1 || leader.group() != leader.pid() || leader.session() != root.pid()) {
      throw new SandboxEstablishmentException("Cannot verify embedded foreground process-group ownership");
    }
    try (TerminalGroupSignal signal = retain.apply(leader.pid())) {
      LinuxProcState retained = read.apply(leader.pid());
      LinuxProcState current = root();
      if (retained == null || retained.birth() != leader.birth() || retained.session() != root.pid()
          || retained.group() != leader.group() || current.foreground() != leader.pid()) {
        throw new SandboxEstablishmentException("Embedded foreground process-group identity changed before continuation");
      }
      signal.resume();
    }
  }

  private LinuxProcState root() {
    LinuxProcState current = read.apply(root.pid());
    if (current == null || current.pid() != root.pid() || current.birth() != root.birth()
        || current.session() != root.pid() || current.group() != root.pid() || current.foreground() <= 1) {
      throw new SandboxEstablishmentException("Embedded terminal root identity is no longer available");
    }
    return current;
  }
}
