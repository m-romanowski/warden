package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.LongFunction;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

final class SessionProcesses implements SessionScan {

  static final Duration BOUND = Duration.ofSeconds(2);
  static final Duration SHORTEST_PAUSE = Duration.ofMillis(1);
  static final Duration LONGEST_PAUSE = Duration.ofMillis(10);

  private static final Path PROC = Path.of("/proc");
  private static final Path LABEL = Path.of("attr", "apparmor", "current");
  private static final Pattern PID = Pattern.compile("[0-9]+");
  private static final String NO_SUCH_PROCESS = "No such process";

  private final Path proc;
  private final long ownPid;
  private final LongFunction<Optional<Runnable>> killerOf;
  private final Duration bound;
  private final ScanPause pausing;
  private final ProcFile files;

  SessionProcesses(Path proc, long ownPid, LongFunction<Optional<Runnable>> killerOf, Duration bound) {
    this(proc, ownPid, killerOf, bound, ScanPause.SLEEPING);
  }

  SessionProcesses(Path proc, long ownPid, LongFunction<Optional<Runnable>> killerOf, Duration bound, ScanPause pausing) {
    this(proc, ownPid, killerOf, bound, pausing, ProcFile.ON_THIS_HOST);
  }

  SessionProcesses(Path proc, long ownPid, LongFunction<Optional<Runnable>> killerOf, Duration bound, ScanPause pausing,
      ProcFile files) {
    this.proc = proc;
    this.ownPid = ownPid;
    this.killerOf = killerOf;
    this.bound = bound;
    this.pausing = pausing;
    this.files = files;
  }

  static SessionProcesses onThisHost() {
    return new SessionProcesses(PROC, ProcessHandle.current()
        .pid(), SessionProcesses::killerOf, BOUND);
  }

  private static Optional<Runnable> killerOf(long pid) {
    return ProcessHandle.of(pid)
        .map(handle -> handle::destroyForcibly);
  }

  @Override
  public SandboxEndScanOutcome scan(String sessionId) {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(sessionId);
    Optional<String> refusal = refusal();
    if (refusal.isPresent()) {
      return SandboxEndScanOutcome.unreadable(refusal.get());
    }
    boolean interrupted = false;
    long deadline = System.nanoTime() + bound.toNanos();
    Duration pause = SHORTEST_PAUSE;
    try {
      while (true) {
        List<SessionProcess> alive = aliveCarrying(names);
        if (alive.isEmpty()) {
          return SandboxEndScanOutcome.empty();
        }
        Optional<SessionProcess> unreachable = alive.stream()
            .filter(process -> process.kill()
                .isEmpty())
            .findFirst();
        if (unreachable.isPresent()) {
          return SandboxEndScanOutcome.carrying(List.of(unreachable.get()
              .pid()), "pid " + unreachable.get()
              .pid() + " carries its label and no handle to it could be taken, so it can neither be killed nor told gone");
        }
        alive.forEach(process -> process.kill()
            .orElseThrow()
            .run());
        if (System.nanoTime() - deadline >= 0) {
          return SandboxEndScanOutcome.carrying(alive.stream()
              .map(SessionProcess::pid)
              .toList(), alive.size() + " processes still carry its label after " + bound.toMillis() + " ms: pid " + pids(alive)
              + ". The kill was refused or has not taken effect");
        }
        try {
          pausing.pause(pause);
        } catch (InterruptedException _) {
          interrupted = true;
        }
        pause = pause.multipliedBy(2)
            .compareTo(LONGEST_PAUSE) < 0 ? pause.multipliedBy(2) : LONGEST_PAUSE;
      }
    } catch (IOException | DirectoryIteratorException unreadable) {
      return SandboxEndScanOutcome.unreadable(proc + " cannot be read, so a process of this session cannot be told from any other: "
          + unreadable);
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private Optional<String> refusal() {
    String self;
    try {
      self = String.valueOf(Files.readSymbolicLink(proc.resolve("self")));
      Files.readString(proc.resolve("self")
          .resolve(LABEL), StandardCharsets.ISO_8859_1);
    } catch (IOException unreadable) {
      return Optional.of(proc + " cannot be read, so a process of this session cannot be told from any other: " + unreadable);
    }
    if (!self.equals(String.valueOf(ownPid))) {
      return Optional.of(proc + "/self names " + self + " and this JVM is pid " + ownPid
          + ", so this " + proc + " is not the JVM's own and its numbers are not this JVM's to kill");
    }
    return Optional.empty();
  }

  private List<SessionProcess> aliveCarrying(AppArmorSessionProfileNames names) throws IOException {
    List<SessionProcess> alive = new ArrayList<>();
    try (DirectoryStream<Path> entries = Files.newDirectoryStream(proc)) {
      for (Path entry : entries) {
        Optional<SessionProcess> process = carrying(entry, names);
        if (process.isPresent()) {
          addInitFirst(alive, process.get());
        }
      }
    }
    return alive;
  }

  private Optional<SessionProcess> carrying(Path entry, AppArmorSessionProfileNames names) throws IOException {
    String name = String.valueOf(entry.getFileName());
    if (!PID.matcher(name)
        .matches()) {
      return Optional.empty();
    }
    long pid = Long.parseLong(name);
    Optional<Runnable> killer = killerOf.apply(pid);
    if (!hasLiveTaskCarrying(entry, names)) {
      return Optional.empty();
    }
    return Optional.of(new SessionProcess(pid, isNamespaceInit(entry), killer));
  }

  private static void addInitFirst(List<SessionProcess> alive, SessionProcess process) {
    if (process.namespaceInit()) {
      alive.addFirst(process);
      return;
    }
    alive.addLast(process);
  }

  private boolean hasLiveTaskCarrying(Path entry, AppArmorSessionProfileNames names) throws IOException {
    try (DirectoryStream<Path> tasks = Files.newDirectoryStream(entry.resolve("task"))) {
      for (Path task : tasks) {
        if (isLiveCarrying(task, names)) {
          return true;
        }
      }
      return false;
    } catch (NoSuchFileException _) {
      return false;
    } catch (FileSystemException failure) {
      if (isGone(failure)) {
        return false;
      }
      throw failure;
    }
  }

  private boolean isLiveCarrying(Path task, AppArmorSessionProfileNames names) throws IOException {
    Optional<String> label = readIfThere(task.resolve(LABEL));
    if (label.isEmpty() || !names.carriedBy(label.get())) {
      return false;
    }
    return readIfThere(task.resolve("stat"))
        .filter(stat -> !isZombie(stat))
        .isPresent();
  }

  private static boolean isZombie(String stat) {
    return stat.charAt(stat.lastIndexOf(')') + 2) == 'Z';
  }

  private Optional<String> readIfThere(Path file) throws IOException {
    try {
      return Optional.of(files.read(file));
    } catch (NoSuchFileException _) {
      return Optional.empty();
    } catch (AccessDeniedException refused) {
      throw refused;
    } catch (FileSystemException failure) {
      if (isGone(failure)) {
        return Optional.empty();
      }
      throw failure;
    } catch (IOException failure) {
      if (NO_SUCH_PROCESS.equals(failure.getMessage())) {
        return Optional.empty();
      }
      throw failure;
    }
  }

  private static boolean isGone(FileSystemException failure) {
    return NO_SUCH_PROCESS.equals(failure.getReason());
  }

  private boolean isNamespaceInit(Path entry) throws IOException {
    return readIfThere(entry.resolve("status"))
        .filter(NamespaceInit::namesInit)
        .isPresent();
  }

  private static String pids(List<SessionProcess> alive) {
    return alive.stream()
        .map(process -> String.valueOf(process.pid()))
        .collect(Collectors.joining(", pid "));
  }
}
