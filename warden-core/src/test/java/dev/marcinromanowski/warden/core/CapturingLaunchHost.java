package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.stream.Stream;

final class CapturingLaunchHost implements BwrapLaunchHost {

  private final BwrapLaunchHost kernel = new KernelBwrapLaunchHost();
  private final List<Long> lastPidReads = new CopyOnWriteArrayList<>();
  private final List<FollowUpCandidate> candidates = new CopyOnWriteArrayList<>();
  private final List<TermDelivery> deliveries = new CopyOnWriteArrayList<>();
  private final List<Long> termsSentAt = new CopyOnWriteArrayList<>();
  private final List<Long> gatesShutAt = new CopyOnWriteArrayList<>();
  private volatile BwrapSession session;
  private volatile Process outer;

  Process outer() {
    return outer;
  }

  BwrapSession session() {
    return session;
  }

  List<Long> lastPidReads() {
    return List.copyOf(lastPidReads);
  }

  List<FollowUpCandidate> followUpCandidates() {
    return List.copyOf(candidates);
  }

  List<TermDelivery> termDeliveries() {
    return List.copyOf(deliveries);
  }

  List<Long> termsSentAt() {
    return List.copyOf(termsSentAt);
  }

  List<Long> gatesShutAt() {
    return List.copyOf(gatesShutAt);
  }

  String sessionId() {
    return String.valueOf(session.root()
        .getFileName());
  }

  @Override
  public void refuseWhereForbidden() {
    kernel.refuseWhereForbidden();
  }

  @Override
  public void requireInstalled() {
    kernel.requireInstalled();
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    session = kernel.open(sessionId, diagnostics, timeouts, sudo);
    return session;
  }

  @Override
  public void loadPolicy(
      SandboxLaunchRequest request,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      SpellingExpansion expansion,
      Path sudo
  ) {
    kernel.loadPolicy(request, names, sessionPaths, expansion, sudo);
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    outer = kernel.start(request, argv);
    return outer;
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts) {
    return kernel.captureInit(outer, names, diagnostics, timeouts);
  }

  @Override
  public InitPidfds initPidfds() {
    return kernel.initPidfds();
  }

  @Override
  public ProcessView processView() {
    ProcessView real = kernel.processView();
    return new ProcessView() {
      @Override
      public long now() {
        return real.now();
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        OptionalLong start = real.startOf(handle);
        List<Long> reads = List.copyOf(lastPidReads);
        OptionalLong readBeforeTheTerm = reads.size() < 2 ? OptionalLong.empty() : OptionalLong.of(reads.get(reads.size() - 2));
        candidates.add(new FollowUpCandidate(handle.pid(), start, handle.info()
            .commandLine()
            .orElse(""), readBeforeTheTerm));
        return start;
      }

      @Override
      public OptionalLong lastPid() {
        OptionalLong last = real.lastPid();
        last.ifPresent(lastPidReads::add);
        return last;
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return real.childrenOf(handle);
      }

      @Override
      public void termSent(ProcessHandle handle) {
        termsSentAt.add(System.nanoTime());
        deliveries.add(deliveryOf(handle));
      }

      @Override
      public void gateShut() {
        gatesShutAt.add(System.nanoTime());
      }
    };
  }

  private static TermDelivery deliveryOf(ProcessHandle handle) {
    String commandLine = handle.info()
        .commandLine()
        .orElse("");
    List<String> status = statusOf(handle.pid());
    OptionalLong pending = mask(status, "SigPnd:");
    OptionalLong sharedPending = mask(status, "ShdPnd:");
    OptionalLong withHandler = mask(status, "SigCgt:");
    OptionalLong ignored = mask(status, "SigIgn:");
    boolean statusRead = Stream.of(pending, sharedPending, withHandler, ignored)
        .allMatch(OptionalLong::isPresent);
    return new TermDelivery(handle.pid(), statusRead, commandLine, pending.orElse(0), sharedPending.orElse(0), withHandler.orElse(0),
        ignored.orElse(0));
  }

  private static List<String> statusOf(long pid) {
    try {
      return Files.readAllLines(Path.of("/proc", String.valueOf(pid), "status"));
    } catch (IOException | RuntimeException gone) {
      return List.of();
    }
  }

  private static OptionalLong mask(List<String> status, String field) {
    return status.stream()
        .filter(line -> line.startsWith(field))
        .mapToLong(line -> Long.parseUnsignedLong(line.substring(field.length())
            .strip(), 16))
        .findFirst();
  }
}
