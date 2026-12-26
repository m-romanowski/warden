package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsReleaseScanPremiseEnforcementTest {

  private static final String R2 = "R2 ";
  private static final String R4 = "R4 ";
  private static final String R7 = "R7 ";
  private static final String RV24 = "RV24 ";
  private static final String UNDECIDED = R7 + "UNDECIDED ";
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(200));
  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final int BSD_WITH_UNIQUE_ID = 18;
  private static final int IDENTITY_BYTES = 192;
  private static final int CTL_KERN = 1;
  private static final int KERN_ARGMAX = 8;
  private static final int KERN_PROCARGS2 = 49;
  private static final int KILL = 9;
  private static final int SOCKINFO_IN = 1;
  private static final int SOCKINFO_TCP = 2;
  private static final int[] STALE_OFFSETS = {1, -1};
  private static final String LIVE_SAME_TOKEN = "live with the same token";
  private static final String ZOMBIE = "zombie";
  private static final String GONE = "gone";
  private static final Duration MEMBER_LIMIT = Duration.ofSeconds(5);
  private static final Duration SETTLE = Duration.ofMillis(200);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(20);
  private static final String PROXY_STARTED = "proxy started port=";
  private static final String LSOF = "/usr/sbin/lsof";

  @TempDir
  private Path temporary;

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();
  private final NativePortKeeperKernel kernel = NativePortKeeperKernel.open();
  private MacOsSessionOwner owner;
  private int hold;
  private MacOsPortKeeper keeper;
  private TestSessionTarget target;
  private MacOsPortKeeperToken token;
  private final Set<String> unobserved = new TreeSet<>();

  @Test
  void ownUidFlavor18Census() throws Exception {
    List<String> printed = new ArrayList<>();
    SandboxedProcess payload = null;
    Optional<ProcessHandle> launched = Optional.empty();
    try {
      startKeeper();
      OsSandboxedProcessLauncher launcher = launcher(sessionRoot());
      payload = launcher.launch(request("exec /bin/sleep 30", Optional.empty()));
      long payloadPid = payload.pid();
      launched = handleOf(payloadPid);
      Set<Long> tree = treeOf(payloadPid);
      int own = kernel.ownPid();
      int argumentBytes = argumentMaximum();
      printed.add(R2 + "self " + own + " keeper " + token.pid() + " payload " + payloadPid + " payload tree " + tree);
      for (int pid : kernel.ownUserProcesses()) {
        printed.add(R2 + "pid " + pid + " mark " + mark(pid, own, payloadPid, tree) + " " + tokenRead(pid) + " "
            + sandboxCheck(pid) + " " + processArguments(pid, argumentBytes));
      }
    } finally {
      printed.add(R2 + closed(payload, launched, List.of()));
      printed.add(R2 + releaseKeeper());
      printed.forEach(System.out::println);
    }
    long eperm = printed.stream()
        .filter(line -> line.contains(" flavor18 count 0 errno 1 "))
        .count();
    System.out.println(R2 + "flavor18 EPERM with 0 bytes on " + eperm + " own-uid pids");

    assertThat(printed)
        .anyMatch(line -> line.contains(" mark keeper ") && line.contains(" flavor18 count " + IDENTITY_BYTES + " ")
            && line.contains(" sandbox_check 0 ") && line.contains(" procargs2 result 0 "))
        .anyMatch(line -> line.contains(" mark payload "));
  }

  @Test
  void staleAuditTokenSignalsNothing() throws Exception {
    List<String> printed = new ArrayList<>();
    int trueKill = Integer.MIN_VALUE;
    String afterTrueKill = "not sent";
    try {
      startKeeper();
      printed.add(R4 + "keeper " + token);
      for (int offset : STALE_OFFSETS) {
        MacOsPortKeeperToken stale = new MacOsPortKeeperToken(token.pid(), token.uid(), token.uniqueId(), token.version() + offset,
            token.ppid(), token.pgid());
        printed.add(staleSignal(stale, 0));
        printed.add(staleSignal(stale, KILL));
        LockSupport.parkNanos(SETTLE.toNanos());
        printed.add(R4 + "keeper after the stale version " + stale.version() + " KILL " + keeperState());
      }
      trueKill = kernel.signal(token, KILL);
      printed.add(R4 + "true version " + token.version() + " KILL returned " + trueKill);
      afterTrueKill = awaitKeeperEnd();
      printed.add(R4 + "keeper after the true KILL " + afterTrueKill);
    } finally {
      printed.add(R4 + releaseKeeper());
      printed.forEach(System.out::println);
    }

    assertThat(trueKill)
        .isZero();
    assertThat(afterTrueKill)
        .isIn(GONE, ZOMBIE);
    assertThat(printed)
        .filteredOn(line -> line.startsWith(R4 + "keeper after the stale version "))
        .isNotEmpty()
        .allMatch(line -> line.endsWith(LIVE_SAME_TOKEN));
    assertThat(printed)
        .filteredOn(line -> line.startsWith(R4 + "stale version "))
        .isNotEmpty()
        .allMatch(line -> line.contains(" returned "));
  }

  private String staleSignal(MacOsPortKeeperToken stale, int signal) {
    String state = keeperState();
    String sent = R4 + "stale version " + stale.version() + " " + (signal == KILL ? "KILL" : "signal 0");
    if (!state.equals(LIVE_SAME_TOKEN)) {
      return sent + " skipped, keeper " + state;
    }
    return sent + " returned " + kernel.signal(stale, signal);
  }

  private String keeperState() {
    return kernel.read(token.pid())
        .map(read -> !read.token()
            .equals(token) ? "read with another token " + read.token() : read.zombie() ? ZOMBIE : LIVE_SAME_TOKEN)
        .orElse(GONE);
  }

  private String awaitKeeperEnd() {
    MonotonicDeadline deadline = MonotonicDeadline.after(MEMBER_LIMIT);
    String state = keeperState();
    while (state.equals(LIVE_SAME_TOKEN) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      state = keeperState();
    }
    return state;
  }

  @Test
  void noSessionMemberHoldsaSocketOnTheProxyPortOrTheMarkedControlPlanePortWhileTheJvmHoldsBoth() throws Exception {
    Path root = sessionRoot();
    int controlPlane = freeLoopbackPort();
    List<String> printed = new ArrayList<>();
    List<String> jvm = new ArrayList<>();
    Map<Integer, ProcessHandle> members = new TreeMap<>();
    Set<Integer> reparented = new TreeSet<>();
    OsSandboxedProcessLauncher launcher = launcher(root);
    SandboxedProcess payload = launcher.launch(request("/bin/sleep 30 & ( /bin/sleep 30 & ) ; wait",
        Optional.of(URI.create("http://127.0.0.1:" + controlPlane + "/"))));
    long payloadPid = payload.pid();
    Optional<ProcessHandle> launched = handleOf(payloadPid);
    try {
      int proxy = proxyPort();
      printed.add(R7 + "P " + proxy + " L " + controlPlane + ", L is the control-plane hint and its marker is on fe80::1%lo0");
      MacOsSessionMetadata metadata = metadataOf(onlySession(root));
      printed.add(R7 + "payload " + payloadPid + " root " + metadata.root());
      awaitTheReparentedMember(metadata, payloadPid, members, reparented);
      printed.add(R7 + "members " + members.keySet() + " reparented outside the payload's tree with parent pid 1 " + reparented);
      printed.addAll(unobserved);
      for (int member : members.keySet()) {
        printed.addAll(socketsOf(member, "member", proxy, controlPlane));
        printed.add(R7 + "member pid " + member + " " + lsof(member));
      }
      jvm.addAll(socketsOf(kernel.ownPid(), "jvm", proxy, controlPlane));
      printed.addAll(jvm);
    } finally {
      printed.add(R7 + closed(payload, launched, members.values()));
      printed.forEach(System.out::println);
    }

    assertThat(jvm)
        .anyMatch(line -> line.endsWith(" on-P"))
        .anyMatch(line -> line.endsWith(" on-L"));
    assertThat(printed)
        .filteredOn(line -> line.startsWith(R7 + "member "))
        .noneMatch(line -> line.endsWith(" on-P") || line.endsWith(" on-L"));
    assertThat(reparented)
        .isNotEmpty();
    assertThat(members.keySet())
        .containsAll(reparented)
        .allMatch(member -> printed.stream()
            .anyMatch(line -> line.matches(R7 + "member pid " + member + " sockets \\d+ of \\d+ descriptors")));
    assertThat(printed)
        .noneMatch(line -> line.startsWith(UNDECIDED));
  }

  @Test
  void secondLaunchWhileaSandboxedPayloadRunsCensus() throws Exception {
    Path root = sessionRoot();
    OsSandboxedProcessLauncher launcher = launcher(root);
    List<String> printed = new ArrayList<>();
    SandboxedProcess first = null;
    SandboxedProcess second = null;
    Optional<ProcessHandle> firstLaunched = Optional.empty();
    Optional<ProcessHandle> secondLaunched = Optional.empty();
    boolean secondAttempted = false;
    try {
      first = launcher.launch(request("exec /bin/sleep 60", Optional.empty()));
      firstLaunched = handleOf(first.pid());
      Path firstSession = onlySession(root);
      MacOsSessionMetadata firstRecord = metadataOf(firstSession);
      int firstPayload = Math.toIntExact(first.pid());
      printed.add(RV24 + "first session " + firstSession.getFileName() + " payload " + firstPayload + " root "
          + firstRecord.root() + " keeper " + firstRecord.portKeeper());
      printed.add(RV24 + "first payload sandboxed: " + awaitSandboxed(firstPayload));
      int argumentBytes = argumentMaximum();
      printed.addAll(census("before the second launch", firstPayload, firstRecord, argumentBytes));
      secondAttempted = true;
      try {
        second = launcher.launch(request("exec /bin/sleep 60", Optional.empty()));
        secondLaunched = handleOf(second.pid());
        Path secondSession = otherSession(root, firstSession);
        MacOsSessionMetadata secondRecord = metadataOf(secondSession);
        printed.add(RV24 + "second launch returned, session " + secondSession.getFileName() + " port-keeper line "
            + secondRecord.portKeeper());
      } catch (RuntimeException refused) {
        printed.add(RV24 + "second launch refused " + refused);
      }
      printed.addAll(census("after the second launch", firstPayload, firstRecord, argumentBytes));
    } finally {
      printed.add(RV24 + "second " + closed(second, secondLaunched, List.of()));
      printed.add(RV24 + "first " + closed(first, firstLaunched, List.of()));
      printed.forEach(System.out::println);
    }

    assertThat(secondAttempted)
        .isTrue();
    assertThat(printed)
        .anyMatch(line -> line.startsWith(RV24 + "before the second launch pid ") && line.contains(" mark first-payload "))
        .anyMatch(line -> line.startsWith(RV24 + "after the second launch pid "))
        .anyMatch(line -> line.startsWith(RV24 + "second launch "));
  }

  private List<String> census(String when, int firstPayload, MacOsSessionMetadata firstRecord, int argumentBytes) {
    List<String> lines = new ArrayList<>();
    int own = kernel.ownPid();
    Set<Long> firstTree = treeOf(firstPayload);
    int firstKeeper = firstRecord.portKeeper()
        .map(MacOsPortKeeperRecord::pid)
        .orElse(-1);
    for (int pid : kernel.ownUserProcesses()) {
      String mark = pid == own ? "self" : pid == firstPayload ? "first-payload" : firstTree.contains((long) pid) ? "first-payload-tree"
          : pid == firstKeeper ? "first-keeper" : "other";
      lines.add(RV24 + when + " pid " + pid + " mark " + mark + " " + tokenRead(pid) + " " + sandboxCheck(pid) + " "
          + processArguments(pid, argumentBytes));
    }
    return lines;
  }

  private static String awaitSandboxed(int pid) {
    MonotonicDeadline deadline = MonotonicDeadline.after(MEMBER_LIMIT);
    String answer = sandboxCheck(pid);
    while (!answer.startsWith("sandbox_check 1 ") && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      answer = sandboxCheck(pid);
    }
    return answer;
  }

  private static Path otherSession(Path root, Path first) throws IOException {
    try (Stream<Path> entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
      List<Path> others = entries.filter(Files::isDirectory)
          .filter(session -> !session.equals(first))
          .toList();
      assertThat(others)
          .hasSize(1);
      return others.getFirst();
    }
  }

  private void startKeeper() throws IOException {
    owner = TestOwners.create(TestSessionRoots.newSession(temporary.toRealPath(), new MacOsDirectoryAcl())
        .path(), new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, TIMEOUTS, lines::add);
    hold = binding.open(false);
    assertThat(hold)
        .isGreaterThan(2);
    assertThat(binding.bindAddress(hold, LOOPBACK, 0))
        .isZero();
    keeper = MacOsPortKeeper.onThisHost(TIMEOUTS, TestOutboxes.handedOver(lines::add, TIMEOUTS));
    target = TestSessionTarget.passing(owner, binding, hold);
    token = keeper.spawn(target);
  }

  private String releaseKeeper() {
    if (owner == null) {
      return "no keeper owner";
    }
    List<MacOsPortKeeperToken> left = List.of();
    try {
      if (token != null) {
        left = keeper.release(TestEndProofs.confirmed(target));
      }
    } finally {
      TestSessions.release(owner);
      if (hold > 2) {
        binding.close(hold);
      }
    }
    return "keeper release left " + left;
  }

  private static String closed(SandboxedProcess payload, Optional<ProcessHandle> launched, Collection<ProcessHandle> listed) {
    if (payload == null) {
      return "no payload";
    }
    String close;
    boolean failed = false;
    try {
      payload.close();
      close = "payload close returned";
    } catch (RuntimeException failure) {
      close = "payload close threw " + failure;
      failed = true;
    }
    if (launched.filter(ProcessHandle::isAlive)
        .isPresent()) {
      launched.get()
          .destroyForcibly();
      close += ", payload still alive, destroyed";
      failed = true;
    }
    if (failed) {
      for (ProcessHandle member : listed) {
        if (member.pid() > 1 && member.isAlive()) {
          member.destroyForcibly();
          close += ", member " + member.pid() + " destroyed";
        }
      }
    }
    return close;
  }

  private static Optional<ProcessHandle> handleOf(long pid) {
    return pid > 1 ? ProcessHandle.of(pid) : Optional.empty();
  }

  private String mark(int pid, int own, long payload, Set<Long> tree) {
    if (pid == own) {
      return "self";
    }
    if (pid == token.pid()) {
      return "keeper";
    }
    if (pid == payload) {
      return "payload";
    }
    return tree.contains((long) pid) ? "payload-tree" : "other";
  }

  private static Set<Long> treeOf(long pid) {
    Set<Long> tree = new TreeSet<>();
    ProcessHandle.of(pid)
        .stream()
        .flatMap(ProcessHandle::descendants)
        .forEach(descendant -> tree.add(descendant.pid()));
    return tree;
  }

  private static String tokenRead(int pid) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment data = arena.allocate(IDENTITY_BYTES, Long.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int count = (int) MacOsProcessCalls.INFO.invokeExact(state, pid, BSD_WITH_UNIQUE_ID, 1L, data, IDENTITY_BYTES);
      int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      String read = "flavor18 count " + count + " errno " + (count > 0 ? "-" : Integer.toString(error));
      if (count == IDENTITY_BYTES) {
        read += " pid-field " + data.get(ValueLayout.JAVA_INT, 12) + " status " + data.get(ValueLayout.JAVA_INT, 4) + " uid "
            + data.get(ValueLayout.JAVA_INT, 20);
      }
      return read;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new IllegalStateException("proc_pidinfo flavor 18 of pid " + pid + " threw", failure);
    }
  }

  private static String sandboxCheck(int pid) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.CHECK_NONE.invokeExact(state, pid, MemorySegment.NULL, 0);
      int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      return "sandbox_check " + result + " errno " + (result < 0 ? Integer.toString(error) : "-");
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new IllegalStateException("sandbox_check of pid " + pid + " threw", failure);
    }
  }

  private static String processArguments(int pid, int argumentBytes) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment name = arena.allocateFrom(ValueLayout.JAVA_INT, CTL_KERN, KERN_PROCARGS2, pid);
      MemorySegment length = arena.allocateFrom(ValueLayout.JAVA_LONG, argumentBytes);
      MemorySegment buffer = arena.allocate(argumentBytes, Integer.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.SYSCTL_NAMED.invokeExact(state, name, 3, buffer, length, MemorySegment.NULL, 0L);
      int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      long size = length.get(ValueLayout.JAVA_LONG, 0);
      String executable = "-";
      if (result == 0 && size >= Integer.BYTES && size <= argumentBytes) {
        executable = PortKeeperCommand.parsed(buffer.asSlice(0, size)
                .toArray(ValueLayout.JAVA_BYTE))
            .map(PortKeeperCommand::executable)
            .orElse("unparsed");
      }
      return "procargs2 result " + result + " errno " + (result == 0 ? "-" : Integer.toString(error)) + " bytes " + size + " exec "
          + executable;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new IllegalStateException("KERN_PROCARGS2 of pid " + pid + " threw", failure);
    }
  }

  private static int argumentMaximum() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment name = arena.allocateFrom(ValueLayout.JAVA_INT, CTL_KERN, KERN_ARGMAX);
      MemorySegment value = arena.allocate(ValueLayout.JAVA_INT);
      MemorySegment length = arena.allocateFrom(ValueLayout.JAVA_LONG, Integer.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.SYSCTL_NAMED.invokeExact(state, name, 2, value, length, MemorySegment.NULL, 0L);
      int maximum = value.get(ValueLayout.JAVA_INT, 0);
      if (result != 0 || maximum < Integer.BYTES) {
        throw new IllegalStateException("kern.argmax answered " + result + " with " + maximum);
      }
      return maximum;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new IllegalStateException("kern.argmax threw", failure);
    }
  }

  private void awaitTheReparentedMember(MacOsSessionMetadata metadata, long payloadPid, Map<Integer, ProcessHandle> members,
      Set<Integer> reparented) {
    MonotonicDeadline deadline = MonotonicDeadline.after(MEMBER_LIMIT);
    observeMembers(metadata, payloadPid, members, reparented);
    while (reparented.isEmpty() && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      observeMembers(metadata, payloadPid, members, reparented);
    }
    LockSupport.parkNanos(SETTLE.toNanos());
    observeMembers(metadata, payloadPid, members, reparented);
  }

  private void observeMembers(MacOsSessionMetadata metadata, long payloadPid, Map<Integer, ProcessHandle> members,
      Set<Integer> reparented) {
    members.clear();
    reparented.clear();
    unobserved.clear();
    Set<Long> tree = treeOf(payloadPid);
    handleOf(payloadPid)
        .ifPresent(handle -> members.put(Math.toIntExact(payloadPid), handle));
    for (long descendant : tree) {
      handleOf(descendant)
          .ifPresent(handle -> members.put(Math.toIntExact(descendant), handle));
    }
    if (metadata.root()
        .isEmpty()) {
      return;
    }
    MacOsSessionMembership membership = new MacOsSessionMembership(MacOsNativeProcessAccess.open(), metadata.root()
        .get(), metadata.signature());
    for (int pid : kernel.ownUserProcesses()) {
      try {
        MacOsSessionObservation observed = membership.observe(pid);
        if (observed.match() == MacOsSessionMatch.RETRY) {
          unobserved.add(UNDECIDED + "pid " + pid + " unobserved, membership answered RETRY");
        } else if (observed.member()) {
          Optional<ProcessHandle> handle = handleOf(pid);
          handle.ifPresent(found -> members.put(pid, found));
          if (pid != payloadPid && !tree.contains((long) pid) && handle.flatMap(ProcessHandle::parent)
              .map(ProcessHandle::pid)
              .filter(parent -> parent == 1)
              .isPresent()) {
            reparented.add(pid);
          }
        }
      } catch (RuntimeException unobservable) {
        unobserved.add(UNDECIDED + "pid " + pid + " unobserved " + unobservable);
      }
    }
  }

  private List<String> socketsOf(int pid, String mark, int proxy, int controlPlane) {
    List<String> found = new ArrayList<>();
    Optional<List<ListedDescriptor>> listed = kernel.descriptors(pid);
    if (listed.isEmpty()) {
      found.add(UNDECIDED + mark + " pid " + pid + " sockets unlisted, the descriptor listing failed");
      return found;
    }
    List<ListedDescriptor> sockets = listed.get()
        .stream()
        .filter(descriptor -> descriptor.type() == ListenerDiscovery.SOCKET_DESCRIPTOR)
        .toList();
    found.add(R7 + mark + " pid " + pid + " sockets " + sockets.size() + " of " + listed.get()
        .size() + " descriptors");
    for (ListedDescriptor socket : sockets) {
      SocketAnswer answer = binding.socketOf(pid, socket.descriptor());
      if (answer.facts()
          .isEmpty()) {
        found.add(UNDECIDED + mark + " pid " + pid + " fd " + socket.descriptor() + " socket info errno " + answer.errno());
        continue;
      }
      SocketFacts facts = answer.facts()
          .get();
      if (facts.kind() != SOCKINFO_IN && facts.kind() != SOCKINFO_TCP) {
        found.add(R7 + mark + " pid " + pid + " fd " + socket.descriptor() + " kind " + facts.kind());
        continue;
      }
      String on = facts.localPort() == proxy ? " on-P" : facts.localPort() == controlPlane ? " on-L" : "";
      found.add(R7 + mark + " pid " + pid + " fd " + socket.descriptor() + " kind " + facts.kind() + " local " + addressOf(facts)
          + " port " + facts.localPort() + on);
    }
    return found;
  }

  private static String addressOf(SocketFacts facts) {
    byte[] local = facts.localAddress();
    try {
      if ((facts.versions() & ListenerDiscovery.IPV4_FLAG) != 0) {
        return InetAddress.getByAddress(Arrays.copyOfRange(local, 12, 16))
            .getHostAddress();
      }
      return InetAddress.getByAddress(local)
          .getHostAddress();
    } catch (UnknownHostException unreadable) {
      return "unreadable " + unreadable;
    }
  }

  private static String lsof(int pid) throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of(LSOF, "-a", "-p", Integer.toString(pid), "-i", "-n", "-P"));
    return "lsof exit " + listed.exitCode() + " " + String.join(" | ", listed.output()
        .strip()
        .lines()
        .toList());
  }

  private static MacOsSessionMetadata metadataOf(Path directory) throws IOException {
    return MacOsSessionMetadata.decode(directory, Files.readAllBytes(directory.resolve(MacOsSessionMetadata.FILE_NAME)),
        new MacOsDirectoryAcl());
  }

  private int proxyPort() {
    return lines.stream()
        .filter(line -> line.startsWith(PROXY_STARTED))
        .map(line -> Integer.parseInt(line.substring(PROXY_STARTED.length())
            .split(" ")[0]))
        .findFirst()
        .orElseThrow();
  }

  private int freeLoopbackPort() {
    int descriptor = binding.open(false);
    try {
      assertThat(binding.bindAddress(descriptor, LOOPBACK, 0))
          .isZero();
      return binding.socketOf(ProcessHandle.current()
          .pid(), descriptor)
          .facts()
          .orElseThrow()
          .localPort();
    } finally {
      binding.close(descriptor);
    }
  }

  private OsSandboxedProcessLauncher launcher(Path root) {
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add, SeatbeltServiceGrants.DECIDED,
        new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS, ProxyLaunchSettings.ofThisMachine(), MacOsLaunchServices.defaults()
            .rootedAt(root));
  }

  private Path sessionRoot() throws IOException {
    return Files.createDirectory(temporary.toRealPath()
        .resolve("sessions"));
  }

  private SandboxLaunchRequest request(String script, Optional<URI> controlPlaneHint) throws IOException {
    Path workspace = temporary.toRealPath();
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .limits(new SandboxLimits(1, SandboxLimits.MIN_PROXY_THREADS))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "premise rows", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .timeouts(TIMEOUTS)
        .logFile(workspace.resolve("payload.log")
            .toFile());
    controlPlaneHint.ifPresent(builder::controlPlaneHint);
    return builder.build();
  }

  private static Path onlySession(Path root) throws IOException {
    try (Stream<Path> entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
      List<Path> sessions = entries.filter(Files::isDirectory)
          .toList();
      assertThat(sessions)
          .hasSize(1);
      return sessions.getFirst();
    }
  }
}
