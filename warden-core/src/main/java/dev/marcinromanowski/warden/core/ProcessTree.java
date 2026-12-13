package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;

final class ProcessTree {

  private static final long EXIT_POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(10);

  private ProcessTree() {
  }

  static void askToStop(Process process, SignalGate gate) {
    ask(BackendExit.of(process), new ArrayList<>(), gate);
  }

  static void destroyTreeForcibly(Process process) {
    destroyTreeForcibly(BackendExit.of(process));
  }

  static void destroyTreeForcibly(BackendExit process) {
    List<ProcessHandle> reached = new ArrayList<>();
    LaunchCleanup.runEach(
        () -> walkInto(reached, process),
        () -> signalEach(reached, ProcessHandle::destroyForcibly),
        () -> process.signal(BackendSignal.KILL)
    );
  }

  static void stop(Process process, Duration graceful, SignalGate gate) {
    stop(BackendExit.of(process), graceful, gate);
  }

  static void stop(BackendExit process, Duration graceful, SignalGate gate) {
    List<ProcessHandle> reached = new ArrayList<>();
    LaunchCleanup.runEach(
        () -> ask(process, reached, gate),
        () -> forceWhatOutlives(process, reached, graceful, () -> {}, gate::killing)
    );
  }

  static void forceWhatOutlivesTheRound(BeyondTheInit round, Duration graceful, Runnable forcedStep) {
    if (allExitWithin(round.process(), round.reached(), graceful, round::askOnceListed)) {
      return;
    }
    LaunchCleanup.runEach(round::killing, forcedStep);
  }

  static void askThroughNamespaceInit(BeyondTheInit round, Duration graceful, Consumer<Runnable> listsAgain) {
    if (round.process()
        .ended()) {
      return;
    }
    long deadline = System.nanoTime() + graceful.toNanos();
    LaunchCleanup.runEach(
        () -> askTheFirstListing(round),
        () -> listsAgain.accept(() -> listAgainUntil(round, deadline))
    );
  }

  static void askTheFirstListing(BeyondTheInit round) {
    LaunchCleanup.runEach(
        () -> askFailuresIntoTheRound(round),
        round::firstListingAsked
    );
  }

  private static void askFailuresIntoTheRound(BeyondTheInit round) {
    try {
      ask(round.process(), false, round.reached(), round::listedBeforeTheTerm, round::listingFailed, round::termSent,
          round::term);
    } catch (Throwable termFailure) {
      round.termFailed(termFailure);
    }
  }

  private static void listAgainUntil(BeyondTheInit round, long deadline) {
    while (stillAsking(round, deadline)) {
      LockSupport.parkNanos(EXIT_POLL_NANOS);
      if (stillAsking(round, deadline)) {
        round.askOnceListed();
      }
    }
  }

  private static boolean stillAsking(BeyondTheInit round, long deadline) {
    return !Thread.currentThread()
        .isInterrupted() && !round.process()
        .ended() && !round.followedUp() && System.nanoTime() - deadline < 0;
  }

  private static void ask(BackendExit process, List<ProcessHandle> reached, SignalGate gate) {
    ask(process, true, reached, asked -> {}, failure -> {
      throw failure;
    }, handle -> {}, gate::term);
  }

  private static void ask(
      BackendExit process,
      boolean asksTheDirectProcess,
      List<ProcessHandle> reached,
      Consumer<List<ProcessHandle>> listed,
      Consumer<RuntimeException> listingFailed,
      Consumer<ProcessHandle> termSent,
      Consumer<Runnable> gate
  ) {
    boolean[] walked = {false};
    LaunchCleanup.runEach(
        () -> {
          try {
            walkInto(reached, process);
          } catch (RuntimeException failure) {
            listingFailed.accept(failure);
            return;
          }
          walked[0] = true;
          listed.accept(List.copyOf(reached));
        },
        () -> signalEach(reached, handle -> gate.accept(() -> {
          if (handle.destroy()) {
            termSent.accept(handle);
          }
        })),
        () -> gate.accept(() -> {
          if (!process.ended() && (asksTheDirectProcess || !walked[0])) {
            process.signal(BackendSignal.TERM);
          }
        })
    );
  }

  private static void walkInto(List<ProcessHandle> reached, BackendExit process) {
    if (!process.ended()) {
      reached.addAll(process.descendants()
          .toList());
    }
  }

  private static void signalEach(List<ProcessHandle> handles, Consumer<ProcessHandle> signal) {
    LaunchCleanup.runEach(handles.stream()
        .map(handle -> (Runnable) () -> signal.accept(handle))
        .toArray(Runnable[]::new));
  }

  private static void forceWhatOutlives(
      BackendExit process,
      List<ProcessHandle> reached,
      Duration graceful,
      Runnable eachPoll,
      Runnable beforeTheKill
  ) {
    if (allExitWithin(process, reached, graceful, eachPoll)) {
      return;
    }
    LaunchCleanup.runEach(
        beforeTheKill,
        () -> signalEach(reached, ProcessHandle::destroyForcibly),
        () -> destroyTreeForcibly(process)
    );
  }

  private static boolean allExitWithin(BackendExit process, List<ProcessHandle> reached, Duration graceful, Runnable eachPoll) {
    long deadline = System.nanoTime() + graceful.toNanos();
    boolean interrupted = false;
    try {
      while (!process.ended() || reached.stream()
          .anyMatch(ProcessHandle::isAlive)) {
        if (System.nanoTime() - deadline >= 0) {
          return false;
        }
        LockSupport.parkNanos(EXIT_POLL_NANOS);
        interrupted |= Thread.interrupted();
        eachPoll.run();
      }
      return true;
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }
}
