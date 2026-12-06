package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class LinuxEmbeddedTerminalTest {
  @Test
  void zombieWithRevokedTerminalIsExitedRatherThanUnavailable() {
    Map<Long, LinuxProcState> states = states();
    LinuxEmbeddedTerminal terminal = terminal(states, _ -> noSignal());
    states.put(100L, new LinuxProcState(100, 'Z', 1, 100, 100, -1, 10));
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
  }

  @Test
  void unsupportedGroupCapabilityRefusesHandoverAndClosesItsLeaseWithoutSendingContinue() {
    AtomicInteger closed = new AtomicInteger();
    AtomicInteger resumed = new AtomicInteger();
    LinuxEmbeddedTerminal terminal = terminal(states(), _ -> new TerminalGroupSignal() {
      @Override
      public void verify() {
        throw new IllegalStateException("group pidfds unavailable");
      }

      @Override
      public void resume() {
        resumed.incrementAndGet();
      }

      @Override
      public void close() {
        closed.incrementAndGet();
      }
    });
    assertThatThrownBy(terminal::verifyCapability)
        .hasMessage("group pidfds unavailable");
    assertThat(resumed.get())
        .isZero();
    assertThat(closed.get())
        .isEqualTo(1);
  }

  @Test
  void theLauncherJvmCannotBeRegisteredAsItsOwnEmbeddedPayload() {
    long pid = ProcessHandle.current()
        .pid();
    assertThatThrownBy(() -> new LinuxEmbeddedTerminal(pid,
        _ -> new LinuxProcState(pid, 'S', 1, pid, pid, pid, 10), List::of, _ -> noSignal()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("launcher JVM");
  }

  @Test
  void observesStoppedForegroundPayloadsWithoutMistakingItsRunningBwrapParentForProgress() {
    Map<Long, LinuxProcState> states = states();
    states.put(102L, state(102, 100, 100, 'T', 12));
    LinuxEmbeddedTerminal terminal = terminal(states, _ -> noSignal());
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.STOPPED);
    states.put(102L, state(102, 100, 100, 'R', 12));
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.RUNNING);
  }

  @Test
  void stoppedBackgroundJobsOrOutsideSessionsDoNotMarkTheForegroundStopped() {
    Map<Long, LinuxProcState> states = states();
    states.put(102L, state(102, 102, 100, 'T', 12));
    states.put(103L, state(103, 100, 999, 'T', 13));
    assertThat(terminal(states, _ -> noSignal()).state())
        .isEqualTo(EmbeddedTerminalState.RUNNING);
  }

  @Test
  void procFailureIsUnavailableRatherThanAnInventedRunningState() {
    LinuxEmbeddedTerminal terminal = new LinuxEmbeddedTerminal(100, states()::get, () -> {
      throw new IllegalStateException("unreadable process table");
    }, _ -> noSignal());
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.UNAVAILABLE);
  }

  @Test
  void resumesTheForegroundJobInsteadOfAlwaysResumingTheRootGroup() {
    Map<Long, LinuxProcState> states = states();
    states.put(100L, new LinuxProcState(100, 'S', 1, 100, 100, 102, 10));
    states.put(102L, state(102, 102, 100, 'T', 12));
    List<Long> opened = new ArrayList<>();
    AtomicInteger resumed = new AtomicInteger();
    LinuxEmbeddedTerminal terminal = terminal(states, leader -> {
      opened.add(leader);
      return signal(resumed);
    });
    terminal.resume();
    assertThat(opened)
        .containsExactly(102L);
    assertThat(resumed.get())
        .isEqualTo(1);
  }

  @Test
  void leaderReuseAfterPidfdOpenRefusesTheSignalAndStillClosesItsLease() {
    Map<Long, LinuxProcState> states = states();
    AtomicInteger resumed = new AtomicInteger();
    AtomicInteger closed = new AtomicInteger();
    LinuxEmbeddedTerminal terminal = terminal(states, _ -> {
      states.put(100L, state(100, 100, 100, 'S', 99));
      return new TerminalGroupSignal() {
        @Override
        public void verify() {}

        @Override
        public void resume() {
          resumed.incrementAndGet();
        }

        @Override
        public void close() {
          closed.incrementAndGet();
        }
      };
    });
    assertThatThrownBy(terminal::resume)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(resumed.get())
        .isZero();
    assertThat(closed.get())
        .isEqualTo(1);
  }

  @Test
  void anOutsideForegroundGroupIsNeverOpenedOrSignalled() {
    Map<Long, LinuxProcState> states = states();
    states.put(100L, new LinuxProcState(100, 'S', 1, 100, 100, 999, 10));
    states.put(999L, state(999, 999, 999, 'T', 99));
    AtomicInteger opened = new AtomicInteger();
    LinuxEmbeddedTerminal terminal = terminal(states, _ -> {
      opened.incrementAndGet();
      return noSignal();
    });
    assertThatThrownBy(terminal::resume)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(opened.get())
        .isZero();
  }

  private static LinuxEmbeddedTerminal terminal(Map<Long, LinuxProcState> states,
      java.util.function.LongFunction<TerminalGroupSignal> retain) {
    return new LinuxEmbeddedTerminal(100, states::get, () -> List.copyOf(states.values()), retain);
  }

  private static Map<Long, LinuxProcState> states() {
    Map<Long, LinuxProcState> states = new HashMap<>();
    states.put(100L, state(100, 100, 100, 'S', 10));
    return states;
  }

  private static LinuxProcState state(long pid, long group, long session, char state, long birth) {
    return new LinuxProcState(pid, state, 100, group, session, group, birth);
  }

  private static TerminalGroupSignal noSignal() {
    return signal(new AtomicInteger());
  }

  private static TerminalGroupSignal signal(AtomicInteger resumed) {
    return new TerminalGroupSignal() {
      @Override
      public void verify() {}

      @Override
      public void resume() {
          resumed.incrementAndGet();
        }

      @Override
      public void close() {}
    };
  }
}
