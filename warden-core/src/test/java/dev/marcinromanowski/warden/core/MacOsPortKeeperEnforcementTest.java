package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsPortKeeperEnforcementTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults();
  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final int ADDRESS_IN_USE = -48;
  private static final int STOPPED = 4;
  private static final int KILL = 9;
  private static final List<Integer> IGNORED_SIGNALS = List.of(1, 2, 15, 3, 13, 18, 21, 22);
  private static final List<String> IGNORED_BY_THE_HOLDER = List.of("HUP", "INT");
  private static final int TERMINATED = 128 + 15;
  private static final List<String> IGNORING_HANGUP_AND_INTERRUPT = List.of("/usr/bin/perl", "-e",
      "$SIG{HUP} = $SIG{INT} = 'IGNORE'; exec { $ARGV[0] } @ARGV; exit 127");
  private static final Duration SETTLE = Duration.ofMillis(200);
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(60);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final MethodHandle SESSION_OF = Linker.nativeLinker()
      .downcallHandle(Linker.nativeLinker()
          .defaultLookup()
          .find("getsid")
          .orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

  @TempDir
  private Path temporary;

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();
  private final NativePortKeeperKernel kernel = NativePortKeeperKernel.open();

  @Test
  void keeperStartsDetachedInItsOwnSessionWithAnEmptyStateAndOnlyDevNullAndThePassedSockets() throws Throwable {
    MacOsSessionOwner owner = TestOwners.create(TestSessionRoots.newSession(temporary.toRealPath(),
        new MacOsDirectoryAcl())
        .path(), new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, TIMEOUTS, lines::add);
    int hold = bound(0);
    int port = portOf(hold);
    int copy = binding.duplicate(hold);
    int unpassed = bound(0);
    int unpassedPort = portOf(unpassed);
    MacOsPortKeeper keeper = MacOsPortKeeper.onThisHost(TIMEOUTS, outbox());
    TestSessionTarget target = TestSessionTarget.passing(owner, binding, hold, copy);
    MacOsPortKeeperToken token = keeper.spawn(target);
    List<String> expected = MacOsPortKeeper.arguments(owner.metadata()
        .nonce()
        .orElseThrow());
    try {
      PortKeeperRead read = kernel.read(token.pid())
          .orElseThrow();
      List<Integer> descriptors = kernel.descriptors(token.pid())
          .orElseThrow()
          .stream()
          .map(ListedDescriptor::descriptor)
          .toList();

      PortKeeperCommand command = kernel.command(token.pid())
          .orElseThrow();

      assertThat(command.executable())
          .isEqualTo(MacOsPortKeeper.PERL);
      assertThat(bytesOf(command.arguments()))
          .isEqualTo(bytesOf(expected));
      assertThat(List.of(read.token()
          .ppid(), read.token()
          .pgid(), (int) SESSION_OF.invokeExact(token.pid())))
          .containsExactly(1, token.pgid(), token.pgid());
      assertThat(token.pgid())
          .isNotIn(token.pid(), (int) SESSION_OF.invokeExact(0), Math.toIntExact(ProcessHandle.current()
              .pid()));
      assertThat(TestProcesses.run(List.of("/usr/sbin/lsof", "-a", "-p", Integer.toString(token.pid()), "-d", "cwd", "-Fn"))
          .output()
          .lines())
          .contains("n/");
      assertThat(TestProcesses.run(List.of("/bin/ps", "-E", "-ww", "-o", "command=", "-p", Integer.toString(token.pid())))
          .output()
          .strip())
          .isEqualTo(String.join(" ", expected));
      assertThat(descriptors)
          .containsExactlyInAnyOrder(0, 1, 2, hold, copy)
          .doesNotContain(unpassed);
      assertThat(Stream.of(0, 1, 2)
          .map(standard -> kernel.vnodePath(token.pid(), standard))
          .toList())
          .containsOnly(Optional.of(MacOsPortKeeper.DEV_NULL));
      assertThat(Stream.of("sigmask=", "blocked=")
          .map(column -> psColumn(column, token.pid()))
          .toList())
          .containsOnly("0");
      assertThat(IGNORED_SIGNALS.stream()
          .map(signal -> afterSignal(token, signal))
          .toList())
          .containsOnly("0 unchanged running");
      binding.close(hold);
      binding.close(copy);
      binding.close(unpassed);
      assertThat(List.of(bindOnce(port), bindOnce(unpassedPort)))
          .containsExactly(ADDRESS_IN_USE, 0);
    } finally {
      releaseAndClose(keeper, target);
    }
    assertThat(bindOnce(port))
        .isZero();
  }

  @Test
  void parentPidWalkFromTheJvmDoesNotReachTheKeeper() throws IOException {
    MacOsSessionOwner owner = TestOwners.create(TestSessionRoots.newSession(temporary.toRealPath(),
        new MacOsDirectoryAcl())
        .path(), new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, TIMEOUTS, lines::add);
    int hold = bound(0);
    MacOsPortKeeper keeper = MacOsPortKeeper.onThisHost(TIMEOUTS, outbox());
    TestSessionTarget target = TestSessionTarget.passing(owner, binding, hold);
    MacOsPortKeeperToken token = keeper.spawn(target);
    try {
      List<Long> ancestors = new ArrayList<>();
      Optional<ProcessHandle> walked = ProcessHandle.of(token.pid());
      while (walked.isPresent() && ancestors.size() < 64) {
        ancestors.add(walked.get()
            .pid());
        walked = walked.get()
            .parent();
      }

      assertThat(ProcessHandle.current()
          .descendants()
          .map(ProcessHandle::pid))
          .doesNotContain((long) token.pid());
      assertThat(ancestors)
          .startsWith((long) token.pid(), 1L)
          .doesNotContain(ProcessHandle.current()
              .pid());
    } finally {
      try {
        releaseAndClose(keeper, target);
      } finally {
        binding.close(hold);
      }
    }
  }

  @Test
  void hangUpInterruptAndTerminateToTheJvmsAndTheKeepersGroupLeaveItAliveAndKillByTokenEndsIt() throws Exception {
    Path protocol = temporary.toRealPath()
        .resolve("protocol");
    Path recorded = temporary.toRealPath()
        .resolve("directory");
    Process holder = holder(protocol, recorded, IGNORING_HANGUP_AND_INTERRUPT);
    List<String> findings = new ArrayList<>();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      MacOsPortKeeperToken token = keeperOf(ready);
      List<Long> groups = List.of(holder.pid(), (long) token.pgid());
      assertThat(groups)
          .allMatch(group -> group > 1);
      List<String> sent = new ArrayList<>();
      for (String signal : IGNORED_BY_THE_HOLDER) {
        for (long group : groups) {
          sent.add(groupKill(signal, group));
        }
      }
      sent.add(groupKill("TERM", token.pgid()));
      LockSupport.parkNanos(SETTLE.toNanos());
      assertThat(holder.isAlive())
          .isTrue();
      sent.add(groupKill("TERM", holder.pid()));
      assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      LockSupport.parkNanos(SETTLE.toNanos());

      assertThat(sent)
          .containsExactly("HUP -" + holder.pid() + " 0", "HUP -" + token.pgid() + " 0", "INT -" + holder.pid() + " 0",
              "INT -" + token.pgid() + " 0", "TERM -" + token.pgid() + " 0", "TERM -" + holder.pid() + " 0");
      assertThat(holder.exitValue())
          .isEqualTo(TERMINATED);
      assertThat(running(token))
          .contains(token);
      assertThat(kernel.signal(token, KILL))
          .isZero();
      assertThat(goneWithin(token, END_LIMIT))
          .isTrue();
    } finally {
      findings.addAll(endTheHolderAndReleaseItsKeeper(holder, recorded, protocol, false));
    }
    assertThat(findings)
        .isEmpty();
  }

  @Test
  void keeperHoldsThePortAfterItsJvmIsKilledAndReleaseByTheRecoveredOwnerFreesIt() throws Exception {
    Path protocol = temporary.toRealPath()
        .resolve("protocol");
    Path recorded = temporary.toRealPath()
        .resolve("directory");
    Process holder = holder(protocol, recorded, List.of());
    List<String> findings = new ArrayList<>();
    AtomicBoolean released = new AtomicBoolean();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      holder.destroyForcibly();
      assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      int port = Integer.parseInt(ready.get(2));

      assertThat(List.of(bindOnce(port), bindOnce(Integer.parseInt(ready.get(3)))))
          .containsExactly(ADDRESS_IN_USE, 0);

      MacOsSessionOwner owner = recovered(Path.of(ready.get(1)));
      MacOsSessionMetadata metadata = owner.metadata();
      PortKeeperReleaseTiming timing = new PortKeeperReleaseTiming(kernel, metadata.portKeeper()
          .map(MacOsPortKeeperRecord::pid)
          .orElse(0));
      SandboxTimeouts finePoll = TIMEOUTS.withPortKeeperReleasePoll(SandboxTimeouts.MINIMUM_PORT_KEEPER_RELEASE_POLL);
      List<MacOsPortKeeperToken> left;
      try {
        left = new MacOsPortKeeper(timing, new PortKeeperWatch(timing), finePoll, outbox())
            .release(TestEndProofs.confirmed(new TestSessionTarget(owner)));
      } finally {
        TestSessions.release(owner);
        released.set(true);
      }
      OptionalLong killToGone = timing.killToGone();
      System.out.println("port keeper KILL to ESRCH or zombie " + (killToGone.isPresent() ? killToGone.getAsLong() + " ns"
          : "not seen") + " against K " + finePoll.portKeeperRelease()
          .toNanos() + " ns at poll " + finePoll.portKeeperReleasePoll()
          .toNanos() + " ns");

      assertThat(metadata.ports())
          .contains(new MacOsSessionPorts(port, OptionalInt.empty()));
      assertThat(metadata.portKeeper()
          .map(line -> line.pid() + " " + Long.toUnsignedString(line.uniqueId()) + " " + line.pidVersion()))
          .contains(String.join(" ", ready.subList(4, 7)));
      assertThat(left)
          .isEmpty();
      assertThat(killToGone)
          .isPresent();
      assertThat(bindOnce(port))
          .isZero();
    } finally {
      findings.addAll(endTheHolderAndReleaseItsKeeper(holder, recorded, protocol, released.get()));
    }
    assertThat(findings)
        .isEmpty();
  }

  private Process holder(Path protocol, Path recorded, List<String> launcher) throws IOException {
    List<String> command = new ArrayList<>(launcher);
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        MacOsPortKeeperHolderMain.class.getName(), temporary.toRealPath()
            .toString(), protocol.toString(), recorded.toString()));
    Process holder = TestProcesses.start(command, temporary.toRealPath(), Map.of());
    if (holder.pid() <= 1) {
      throw new IllegalStateException("the holder JVM started with pid " + holder.pid());
    }
    return holder;
  }

  private MacOsPortKeeperToken keeperOf(List<String> ready) {
    int pid = Integer.parseInt(ready.get(4));
    assertThat(pid)
        .isGreaterThan(1);
    MacOsPortKeeperToken token = kernel.read(pid)
        .orElseThrow()
        .token();
    assertThat(List.of(Long.toUnsignedString(token.uniqueId()), Integer.toString(token.version())))
        .containsExactly(ready.get(5), ready.get(6));
    return token;
  }

  private static String groupKill(String signal, long group) throws IOException {
    return signal + " -" + group + " " + TestProcesses.run(List.of("/bin/kill", "-" + signal, "--", "-" + group))
        .exitCode();
  }

  private Optional<MacOsPortKeeperToken> running(MacOsPortKeeperToken token) {
    return kernel.read(token.pid())
        .filter(read -> !read.zombie())
        .map(PortKeeperRead::token);
  }

  private List<String> endTheHolderAndReleaseItsKeeper(Process holder, Path recorded, Path protocol, boolean releasedByTheRow)
      throws Exception {
    List<String> findings = new ArrayList<>();
    try {
      TestProcesses.killProcessGroup(holder);
      assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      if (!releasedByTheRow) {
        Optional<String> unreleased = releaseTheRecordedSession(recorded);
        unreleased.ifPresent(findings::add);
      }
    } finally {
      Optional<String> outlived = killTheRecordedKeeper(protocol);
      outlived.ifPresent(findings::add);
    }
    findings.forEach(System.out::println);
    return findings;
  }

  private Optional<String> releaseTheRecordedSession(Path recorded) throws Exception {
    if (!Files.exists(recorded)) {
      return Optional.of("the holder recorded no session directory, so no recovery release ran");
    }
    String written = Files.readString(recorded);
    Path directory = Path.of(written.strip());
    if (!written.endsWith("\n") || !Files.isDirectory(directory)) {
      return Optional.of("the holder's record " + written.strip() + " names no session directory, so no recovery release ran");
    }
    releaseAndClose(MacOsPortKeeper.onThisHost(TIMEOUTS, outbox()), new TestSessionTarget(recovered(directory)));
    return Optional.empty();
  }

  private Optional<String> killTheRecordedKeeper(Path protocol) throws IOException {
    if (!Files.exists(protocol)) {
      return Optional.empty();
    }
    List<String> ready = List.of(Files.readString(protocol)
        .strip()
        .split(" "));
    if (ready.size() < 6 || !ready.get(4)
        .matches("[0-9]+") || Integer.parseInt(ready.get(4)) <= 1) {
      return Optional.empty();
    }
    Optional<MacOsPortKeeperToken> live;
    try {
      live = kernel.read(Integer.parseInt(ready.get(4)))
          .filter(read -> !read.zombie())
          .map(PortKeeperRead::token)
          .filter(token -> Long.toUnsignedString(token.uniqueId())
              .equals(ready.get(5)));
    } catch (PortKeeperReadRefused refused) {
      return Optional.of("the recorded keeper " + ready.get(4) + " could not be read after the release: " + refused.getMessage());
    }
    return live.map(token -> "the recorded keeper " + ready.get(4) + " outlived the release, KILL returned " + kernel.signal(token,
        KILL));
  }

  private static void releaseAndClose(MacOsPortKeeper keeper, TestSessionTarget target) {
    List<MacOsPortKeeperToken> left;
    try {
      left = keeper.release(TestEndProofs.confirmed(target));
    } finally {
      TestSessions.release(target.owner());
    }
    assertThat(left)
        .isEmpty();
    assertThat(target.directory())
        .doesNotExist();
  }

  private MacOsSessionOwner recovered(Path directory) throws IOException {
    return TestOwners.recover(directory, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Duration.ofSeconds(3),
            lines::add)
        .orElseThrow();
  }

  private SessionOutbox outbox() {
    return SessionOutbox.handedOver(lines::add, TIMEOUTS);
  }

  private String afterSignal(MacOsPortKeeperToken token, int signal) {
    int sent = kernel.signal(token, signal);
    MonotonicDeadline settled = MonotonicDeadline.after(SETTLE);
    boolean unchanged = true;
    boolean running = true;
    while (settled.ahead()) {
      Optional<PortKeeperRead> read = kernel.read(token.pid());
      unchanged &= read.map(PortKeeperRead::token)
          .filter(token::equals)
          .isPresent();
      running &= read.filter(answered -> answered.status() != STOPPED && !answered.zombie())
          .isPresent();
      LockSupport.parkNanos(POLL_NANOS);
    }
    return sent + (unchanged ? " unchanged" : " changed") + (running ? " running" : " stopped or ended");
  }

  private boolean goneWithin(MacOsPortKeeperToken token, Duration limit) {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    while (deadline.ahead()) {
      if (kernel.read(token.pid())
          .filter(read -> !read.zombie() && read.token()
              .uniqueId() == token.uniqueId())
          .isEmpty()) {
        return true;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return false;
  }

  private static String psColumn(String column, int pid) {
    try {
      return TestProcesses.run(List.of("/bin/ps", "-o", column, "-p", Integer.toString(pid)))
          .output()
          .strip();
    } catch (IOException unreadable) {
      return "unreadable " + unreadable;
    }
  }

  private static List<String> protocolLine(Process holder, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (holder.isAlive() && deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith("\n")) {
          return List.of(written.strip()
              .split(" "));
        }
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return List.of("no protocol line, holder alive " + holder.isAlive());
  }

  private int bound(int port) {
    int descriptor = binding.open(false);
    assertThat(descriptor)
        .isGreaterThan(2);
    assertThat(binding.bindAddress(descriptor, LOOPBACK, port))
        .isZero();
    return descriptor;
  }

  private int bindOnce(int port) {
    int descriptor = binding.open(false);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      return binding.bindAddress(descriptor, LOOPBACK, port);
    } finally {
      binding.close(descriptor);
    }
  }

  private int portOf(int descriptor) {
    return binding.socketOf(ProcessHandle.current()
        .pid(), descriptor)
        .facts()
        .orElseThrow()
        .localPort();
  }

  private static List<Byte> bytesOf(List<String> arguments) {
    List<Byte> bytes = new ArrayList<>();
    for (String argument : arguments) {
      for (byte value : argument.getBytes(StandardCharsets.UTF_8)) {
        bytes.add(value);
      }
      bytes.add((byte) 0);
    }
    return bytes;
  }
}
