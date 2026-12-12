package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxResource;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.EnumMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class LaunchCleanup {

  private LaunchCleanup() {
  }

  static Runnable eachOf(Runnable... steps) {
    return () -> runEach(steps);
  }

  static void runEach(Runnable... steps) {
    Throwable first = null;
    boolean interrupted = Thread.interrupted();
    for (Runnable step : steps) {
      try {
        step.run();
      } catch (Throwable stepFailure) {
        first = carried(first, stepFailure);
      }
      interrupted |= Thread.interrupted();
    }
    restoreInterrupt(interrupted);
    throwIfPresent(first);
  }

  static Map<SandboxResource, Throwable> runEachTagged(List<TaggedStep> steps) {
    Map<SandboxResource, Throwable> failures = new EnumMap<>(SandboxResource.class);
    boolean interrupted = Thread.interrupted();
    for (TaggedStep tagged : steps) {
      try {
        tagged.step()
            .run();
      } catch (Throwable stepFailure) {
        failures.merge(tagged.resource(), stepFailure, LaunchCleanup::carried);
      }
      interrupted |= Thread.interrupted();
    }
    restoreInterrupt(interrupted);
    return failures;
  }

  static void releaseOnto(Throwable launchFailure, Runnable... steps) {
    boolean interrupted = Thread.interrupted();
    for (Runnable step : steps) {
      try {
        step.run();
      } catch (Throwable stepFailure) {
        suppressOnto(launchFailure, stepFailure);
      }
      interrupted |= Thread.interrupted();
    }
    restoreInterrupt(interrupted);
  }

  private static void restoreInterrupt(boolean interrupted) {
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  static Throwable carried(Throwable first, Throwable next) {
    if (first == null) {
      return next;
    }
    if (next != null) {
      suppressOnto(first, next);
    }
    return first;
  }

  static void suppressAll(Throwable carrier, Throwable... failures) {
    for (Throwable failure : failures) {
      if (failure != null) {
        suppressOnto(carrier, failure);
      }
    }
  }

  static void suppressOnto(Throwable carrier, Throwable failure) {
    if (!alreadyCarries(carrier, failure)) {
      carrier.addSuppressed(failure);
    }
  }

  private static boolean alreadyCarries(Throwable carrier, Throwable failure) {
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    Deque<Throwable> walk = new ArrayDeque<>(List.of(carrier));
    while (!walk.isEmpty()) {
      Throwable current = walk.pop();
      if (current == failure) {
        return true;
      }
      if (seen.add(current)) {
        walk.addAll(List.of(current.getSuppressed()));
        causeOf(current)
            .ifPresent(walk::add);
      }
    }
    return false;
  }

  private static Optional<Throwable> causeOf(Throwable failure) {
    try {
      return Optional.ofNullable(failure.getCause());
    } catch (Throwable _) {
      return Optional.empty();
    }
  }

  static void throwIfPresent(Throwable failure) {
    if (failure != null) {
      LaunchCleanup.<RuntimeException>throwUndeclared(failure);
    }
  }

  @SuppressWarnings("unchecked")
  private static <E extends Throwable> void throwUndeclared(Throwable failure) throws E {
    throw (E) failure;
  }
}
