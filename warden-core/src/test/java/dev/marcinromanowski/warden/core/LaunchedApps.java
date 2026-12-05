package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class LaunchedApps implements AutoCloseable {

  static final Duration CLOSE_LIMIT = Duration.ofSeconds(10);
  private static final Map<String, List<String>> SAFARI_AND_TERMINAL = Map.of(
      "Safari", List.of("com.apple.WebKit.", "com.apple.Safari."),
      "Terminal", List.of()
  );
  private static final Map<String, String> BUNDLE_EXECUTABLES = Map.of(
      "Safari", "/Safari.app/Contents/MacOS/Safari",
      "Terminal", "/Terminal.app/Contents/MacOS/Terminal"
  );
  private static final Duration TERMINATION_WAIT = Duration.ofSeconds(5);
  private static final Duration KILL_WAIT = Duration.ofSeconds(1);
  private static final long LAUNCHD = 1;

  private final Map<String, List<String>> helpersByApplication;
  private final Map<String, String> bundleExecutables;
  private final Supplier<Stream<ProcessHandle>> processes;
  private final Set<Long> before;
  private final Set<Long> condemned = new HashSet<>();

  private LaunchedApps(
      Map<String, List<String>> helpersByApplication,
      Map<String, String> bundleExecutables,
      Supplier<Stream<ProcessHandle>> processes
  ) {
    this.helpersByApplication = helpersByApplication;
    this.bundleExecutables = bundleExecutables;
    this.processes = processes;
    this.before = named()
        .stream()
        .map(ProcessHandle::pid)
        .collect(Collectors.toSet());
  }

  static LaunchedApps watch() {
    return watch(SAFARI_AND_TERMINAL, BUNDLE_EXECUTABLES);
  }

  static LaunchedApps watch(Map<String, List<String>> helpersByApplication) {
    return watch(helpersByApplication, Map.of());
  }

  static LaunchedApps watch(Map<String, List<String>> helpersByApplication, Map<String, String> bundleExecutables) {
    return watch(helpersByApplication, bundleExecutables, ProcessHandle::allProcesses);
  }

  static LaunchedApps watch(
      Map<String, List<String>> helpersByApplication,
      Map<String, String> bundleExecutables,
      Supplier<Stream<ProcessHandle>> processes
  ) {
    return new LaunchedApps(helpersByApplication, bundleExecutables, processes);
  }

  @Override
  public void close() {
    Instant deadline = Instant.now()
        .plus(CLOSE_LIMIT);
    List<ProcessHandle> launched = toStop();
    launched.forEach(ProcessHandle::destroy);
    awaitAll(launched, earliest(Instant.now()
        .plus(TERMINATION_WAIT), deadline));
    List<ProcessHandle> left = toStop();
    while (!left.isEmpty() && Instant.now()
        .isBefore(deadline)) {
      left.forEach(ProcessHandle::destroyForcibly);
      awaitAll(left, earliest(Instant.now()
          .plus(KILL_WAIT), deadline));
      left = toStop();
    }

    assertThat(left.stream()
        .map(ProcessHandle::pid)
        .toList())
        .isEmpty();
  }

  private List<ProcessHandle> toStop() {
    List<ProcessHandle> appeared = named()
        .stream()
        .filter(process -> !before.contains(process.pid()))
        .toList();
    appeared.stream()
        .filter(this::application)
        .forEach(process -> condemned.add(process.pid()));
    boolean grew = true;
    while (grew) {
      grew = false;
      for (ProcessHandle process : appeared) {
        if (!condemned.contains(process.pid()) && helper(process) && startedByCondemned(process)) {
          condemned.add(process.pid());
          grew = true;
        }
      }
    }
    return appeared.stream()
        .filter(process -> condemned.contains(process.pid()))
        .filter(ProcessHandle::isAlive)
        .toList();
  }

  private boolean startedByCondemned(ProcessHandle process) {
    return origin(process)
        .filter(condemned::contains)
        .isPresent();
  }

  private boolean application(ProcessHandle process) {
    Optional<String> name = executableName(process)
        .filter(helpersByApplication::containsKey);
    return name.isPresent() && process.info()
        .command()
        .filter(command -> command.endsWith(bundleExecutables.getOrDefault(name.get(), "/" + name.get())))
        .isPresent();
  }

  private boolean helper(ProcessHandle process) {
    return executableName(process)
        .filter(this::helperName)
        .isPresent();
  }

  private boolean helperName(String name) {
    return helpersByApplication.values()
        .stream()
        .flatMap(List::stream)
        .anyMatch(name::startsWith);
  }

  private static Optional<Long> origin(ProcessHandle process) {
    Optional<Long> parent = process.parent()
        .map(ProcessHandle::pid)
        .filter(pid -> pid != LAUNCHD);
    if (parent.isPresent()) {
      return parent;
    }
    return ResponsibleProcess.of(process.pid())
        .filter(responsible -> responsible != process.pid());
  }

  private List<ProcessHandle> named() {
    return processes.get()
        .filter(process -> executableName(process)
            .filter(name -> helpersByApplication.containsKey(name) || helperName(name))
            .isPresent())
        .toList();
  }

  private static Optional<String> executableName(ProcessHandle process) {
    return process.info()
        .command()
        .map(command -> String.valueOf(Path.of(command)
            .getFileName()));
  }

  private static Instant earliest(Instant one, Instant other) {
    return one.isBefore(other) ? one : other;
  }

  private static void awaitAll(List<ProcessHandle> processes, Instant deadline) {
    processes.forEach(process -> awaitUntil(process, deadline));
  }

  private static void awaitUntil(ProcessHandle process, Instant deadline) {
    try {
      process.onExit()
          .get(Math.max(0, Duration.between(Instant.now(), deadline)
              .toMillis()), TimeUnit.MILLISECONDS);
    } catch (TimeoutException _) {
      return;
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    } catch (ExecutionException unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }
}
