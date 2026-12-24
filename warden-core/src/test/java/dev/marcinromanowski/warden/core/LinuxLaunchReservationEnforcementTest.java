package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class LinuxLaunchReservationEnforcementTest {

  private static final int RUNS = 5;
  private static final String STARTED_ON = "proxy started unixDomainSocket=";
  private static final Duration BOUND = Duration.ofSeconds(1);
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final long POLL_NANOS = TimeUnit.MICROSECONDS.toNanos(100);
  private static final int SIGKILL = 9;
  private static final int SIGSTOP = 19;
  private static final FfmPidfdBinding PIDFDS = FfmPidfdBinding.link();

  private final ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
  private int launches;

  @TempDir
  private Path scratch;

  @Test
  void launchRefusedAtThePayloadStartBoundReturnsItsReservationAndLeavesNoListenerAndNoProxyThread() throws Exception {
    List<String> outcomes = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.add(refusedAtTheBound());
    }
    System.out.println("OBSERVED reservation at the payloadStart refusal " + outcomes);

    assertThat(outcomes)
        .containsOnly(expected("refused at the bound"));
  }

  @Test
  void launchRefusedAtTheByteReturnsItsReservationAndLeavesNoListenerAndNoProxyThread() throws Exception {
    List<String> outcomes = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      outcomes.add(refusedAtTheByte());
    }
    System.out.println("OBSERVED reservation at the byte refusal " + outcomes);

    assertThat(outcomes)
        .containsOnly(expected("refused at the byte"));
  }

  private static String expected(String refusal) {
    return refusal + ", held reserved " + ProxyBudgetLedger.descriptorsFor(SandboxLimits.DEFAULT_PROXY_CONNECTIONS,
        ProxyFixedShare.onLinux(SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS), 0)
        + " accepting more threads, after reserved 0 0 not accepting no threads left";
  }

  private String refusedAtTheBound() throws Exception {
    Set<String> poolsBefore = JettyPoolThreads.names();
    List<Path> sockets = new CopyOnWriteArrayList<>();
    List<String> held = new CopyOnWriteArrayList<>();
    AtomicBoolean seamed = new AtomicBoolean();
    int[] descriptors = {-1, -1};
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
        .readingThrough(real -> file -> {
          if (file.endsWith("wchan") && seamed.compareAndSet(false, true)) {
            long init = Long.parseLong(file.getParent()
                .getFileName()
                .toString());
            long command = until(() -> firstChild(init));
            descriptors[0] = (int) PIDFDS.open(init);
            descriptors[1] = command > 0 ? (int) PIDFDS.open(command) : -1;
            sent(descriptors[0], SIGSTOP);
            sent(descriptors[1], SIGSTOP);
            held.add(held(sockets, poolsBefore));
          }
          return real.read(file);
        });
    String outcome = outcome(host, sockets, request(BOUND), "did not wait on bwrap's command process", "refused at the bound");
    for (int descriptor : descriptors) {
      sent(descriptor, SIGKILL);
      if (descriptor >= 0) {
        PIDFDS.close(descriptor);
      }
    }
    return outcome + ", held " + String.join("|", held) + ", after " + after(sockets, poolsBefore);
  }

  private String refusedAtTheByte() throws Exception {
    Set<String> poolsBefore = JettyPoolThreads.names();
    List<Path> sockets = new CopyOnWriteArrayList<>();
    List<String> held = new CopyOnWriteArrayList<>();
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.after(outer -> {
      held.add(held(sockets, poolsBefore));
      outer.destroyForcibly();
      awaitEnd(outer);
      awaitGone(host[0].initPid());
    });
    String outcome = outcome(host[0], sockets, request(SandboxTimeouts.DEFAULT_PAYLOAD_START), "writing the byte that lets the"
        + " payload go", "refused at the byte");
    return outcome + ", held " + String.join("|", held) + ", after " + after(sockets, poolsBefore);
  }

  private String outcome(BwrapLaunchHost host, List<Path> sockets, SandboxLaunchRequest request, String refusal, String named) {
    BwrapSandboxedProcessLauncher launcher = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), line -> {
      if (line.startsWith(STARTED_ON)) {
        sockets.add(Path.of(line.substring(STARTED_ON.length())
            .strip()));
      }
    }, host, HostToolFacts.ON_LINUX, AppArmorSessionPolicy::uidOfThisProcessOrRefuse, ledger);
    try (SandboxedProcess process = launcher.launch(request)) {
      process.waitFor(END_LIMIT);
      return "accepted";
    } catch (SandboxEstablishmentException refused) {
      return refused.getMessage()
          .contains(refusal) ? named : "refused: " + refused.getMessage();
    }
  }

  private String held(List<Path> sockets, Set<String> poolsBefore) {
    return "reserved " + ledger.reservedDescriptors() + (sockets.size() == 1 && accepts(sockets.getFirst()) ? " accepting"
        : " not accepting") + (JettyPoolThreads.startedSince(poolsBefore)
        .isEmpty() ? " no more threads" : " more threads");
  }

  private String after(List<Path> sockets, Set<String> poolsBefore) throws InterruptedException {
    Set<String> ownPools = JettyPoolThreads.startedSince(poolsBefore);
    JettyPoolThreads.join(ownPools, List.of());
    List<Thread> left = JettyPoolThreads.liveIn(ownPools);
    return "reserved " + ledger.reservedDescriptors() + " " + ledger.reservedThreads() + (sockets.size() == 1 && !accepts(
        sockets.getFirst()) ? " not accepting" : " accepting") + (left.isEmpty() ? " no threads left" : " threads left " + left);
  }

  private SandboxLaunchRequest request(Duration payloadStart) throws IOException {
    String name = "reserved-" + launches++;
    Path root = Files.createDirectories(scratch.resolve(name));
    return SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > ran")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve(name + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE))
        .timeouts(SandboxTimeouts.defaults()
            .withPayloadStart(payloadStart))
        .build();
  }

  private static boolean accepts(Path socket) {
    try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      return probe.connect(UnixDomainSocketAddress.of(socket));
    } catch (IOException refused) {
      return false;
    }
  }

  private static boolean sent(int descriptor, int signal) {
    return descriptor >= 0 && PIDFDS.sendSignal(descriptor, signal) == 0;
  }

  private static long firstChild(long pid) {
    try {
      String children = Files.readString(Path.of("/proc", String.valueOf(pid), "task", String.valueOf(pid), "children"))
          .strip();
      return children.isEmpty() ? -1 : Long.parseLong(children.split(" ")[0]);
    } catch (IOException gone) {
      return -1;
    }
  }

  private static long until(LongSupplier found) {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      long value = found.getAsLong();
      if (value > 0) {
        return value;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return -1;
  }

  private static void awaitGone(long pid) {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (Files.exists(Path.of("/proc", String.valueOf(pid))) && System.nanoTime() - deadline < 0) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
    }
  }

  private static void awaitEnd(Process process) {
    try {
      process.waitFor(END_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
