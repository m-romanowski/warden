package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsPortKeeperTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults();
  private static final long WATCH_END_SECONDS = 10;
  private static final String WATCH_THREAD = "warden-port-keeper-watch";

  @TempDir
  private Path temporary;

  private final ScriptedPortKeeperKernel kernel = new ScriptedPortKeeperKernel();
  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final List<String> consumerThreads = new CopyOnWriteArrayList<>();
  private final List<Throwable> defects = new CopyOnWriteArrayList<>();
  private SessionOutbox outbox;
  private Thread drainer;
  private PortKeeperWatch watch;
  private MacOsPortKeeper keeper;
  private SessionSocketDirectory directory;
  private MacOsSessionOwner owner;
  private TestSessionTarget target;
  private String nonce;

  @BeforeEach
  void createTheSession() {
    directory = TestSessionRoots.newSession(temporary, new StubDirectoryAcl());
    owner = TestOwners.create(directory.path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
    target = TestSessionTarget.passing(owner, RecordingHoldSocketBinding.asSet(), ScriptedPortKeeperKernel.PASSED);
    nonce = owner.metadata()
        .nonce()
        .orElseThrow();
    watch = new PortKeeperWatch(kernel);
    outbox = deliveringTo(lines::add, defects::add);
    keeper = new MacOsPortKeeper(kernel, watch, TIMEOUTS, outbox);
  }

  @AfterEach
  void releaseTheSession() throws Exception {
    try {
      keeper.release(TestEndProofs.confirmed(target));
      for (ScriptedPortKeeperEvents events : kernel.opened) {
        assertThat(events.closed.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
            .isTrue();
      }
      assertThat(consumerThreads)
          .doesNotContain(WATCH_THREAD);
      assertThat(defects)
          .isEmpty();
    } finally {
      TestSessions.release(owner);
    }
  }

  @Test
  void spawnPassesOnlyTheGivenDescriptorsDevNullAndRootWithTheFourFlagsAndAnEmptyEnvironment() {
    keeper.spawn(target);

    assertThat(kernel.spawns)
        .containsExactly(new PortKeeperSpawn("/usr/bin/perl", List.of("/usr/bin/perl", "-t", "-X", "-f", "-C0", "-e",
            "$SIG{$_}=\"IGNORE\" for qw(HUP INT TERM QUIT PIPE TSTP TTIN TTOU);my $p=fork;exit 1 unless defined $p;exit 0 if $p;"
                + "select(undef,undef,undef,undef) while 1", nonce), List.of(), (short) (0x0400 | 0x4000 | 0x0008 | 0x0004), 0,
            0x7FFF_FFFF & ~(1 << (9 - 1)) & ~(1 << (17 - 1)), List.of(PortKeeperFileAction.open(0, "/dev/null", 0),
            PortKeeperFileAction.open(1, "/dev/null", 1), PortKeeperFileAction.open(2, "/dev/null", 1),
            PortKeeperFileAction.inherit(7), PortKeeperFileAction.inherit(8), PortKeeperFileAction.chdir("/"))));
  }

  @Test
  void verifiedKeeperIsRecordedWithItsPortsAndBootAndArmed() throws Exception {
    MacOsPortKeeperToken started = keeper.spawn(target);

    assertThat(started)
        .isEqualTo(kernel.processes.get(ScriptedPortKeeperKernel.KEEPER)
            .token());
    assertThat(owner.metadata()
        .ports())
        .contains(new MacOsSessionPorts(ScriptedPortKeeperKernel.PORT, OptionalInt.empty()));
    assertThat(owner.metadata()
        .portKeeper())
        .contains(new MacOsPortKeeperRecord(started.pid(), started.uid(), started.uniqueId(), started.version(),
            ScriptedPortKeeperKernel.BOOT));
    assertThat(recordLines())
        .contains("ports P 41001 L none", "port-keeper 4101 501 94101 1 " + ScriptedPortKeeperKernel.BOOT);
    assertThat(watch.armed(started))
        .isTrue();
    assertThat(kernel.signals)
        .isEmpty();
    assertThat(kernel.unreapedChild())
        .isFalse();
  }

  @Test
  void keeperKeepsTheHoldsAndTheMarkerAndRecordsBothPorts() throws Exception {
    target = target.withMarker(marker());

    keeper.spawn(target);

    assertThat(kernel.spawns.getFirst()
        .fileActions())
        .containsExactlyInAnyOrder(PortKeeperFileAction.open(0, MacOsPortKeeper.DEV_NULL, MacOsPortKeeper.READ_ONLY),
            PortKeeperFileAction.open(1, MacOsPortKeeper.DEV_NULL, MacOsPortKeeper.WRITE_ONLY),
            PortKeeperFileAction.open(2, MacOsPortKeeper.DEV_NULL, MacOsPortKeeper.WRITE_ONLY), PortKeeperFileAction.inherit(7),
            PortKeeperFileAction.inherit(8), PortKeeperFileAction.inherit(ScriptedPortKeeperKernel.MARKER),
            PortKeeperFileAction.chdir("/"));
    assertThat(kernel.processes.get(ScriptedPortKeeperKernel.KEEPER).descriptors)
        .containsKeys(7, 8, ScriptedPortKeeperKernel.MARKER);
    assertThat(owner.metadata()
        .ports())
        .contains(new MacOsSessionPorts(ScriptedPortKeeperKernel.PORT, OptionalInt.of(ScriptedPortKeeperKernel.CONTROL_PLANE)));
    assertThat(recordLines())
        .contains("ports P 41001 L 41002");
  }

  @Test
  void holdsOnTwoPortsStillRefuseWithaMarker() {
    target = target.withMarker(marker());
    kernel.own.descriptors.put(8, ScriptedKeeperDescriptor.socket(0xA7, ScriptedPortKeeperKernel.PORT + 7));

    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("must hold one port");
    assertThat(kernel.spawns)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("markersElsewhere")
  void markerThatIsNotOnTheLinkLocalLoopbackAtItsPortRefusesBeforeTheSpawn(String where, InetAddress address, int port) {
    target = target.withMarker(marker());
    kernel.own.descriptors.put(ScriptedPortKeeperKernel.MARKER, ScriptedKeeperDescriptor.socketAt(0xA9, address, port));

    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("the control-plane marker of a macOS port keeper must be on fe80::1%lo0 port 41002");
    assertThat(kernel.spawns)
        .isEmpty();
    assertThat(owner.metadata()
        .ports())
        .isEmpty();
  }

  static Stream<Arguments> markersElsewhere() {
    return Stream.of(Arguments.of("127.0.0.1", InetAddress.ofLiteral("127.0.0.1"), ScriptedPortKeeperKernel.CONTROL_PLANE),
        Arguments.of("::1", InetAddress.ofLiteral("::1"), ScriptedPortKeeperKernel.CONTROL_PLANE),
        Arguments.of("fe80::2", InetAddress.ofLiteral("fe80::2"), ScriptedPortKeeperKernel.CONTROL_PLANE),
        Arguments.of("fe80::1 embedding another interface's scope", InetAddress.ofLiteral("fe80:7f::1"),
            ScriptedPortKeeperKernel.CONTROL_PLANE),
        Arguments.of("fe80::1 on the proxy port", ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK, ScriptedPortKeeperKernel.PORT),
        Arguments.of("fe80::1 read with scope 0", InetAddress.ofLiteral("fe80::1"), ScriptedPortKeeperKernel.CONTROL_PLANE));
  }

  @Test
  void markerReadWithlo0sScopeEmbeddedInTheAddressIsOnTheLinkLocalLoopback() throws Exception {
    target = target.withMarker(marker());
    byte[] embedded = ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK.getAddress();
    embedded[3] = (byte) NetworkInterface.getByName("lo0")
        .getIndex();
    kernel.own.descriptors.put(ScriptedPortKeeperKernel.MARKER, ScriptedKeeperDescriptor.socketAt(0xA9,
        InetAddress.getByAddress(embedded), ScriptedPortKeeperKernel.CONTROL_PLANE));

    keeper.spawn(target);

    assertThat(owner.metadata()
        .ports())
        .contains(new MacOsSessionPorts(ScriptedPortKeeperKernel.PORT, OptionalInt.of(ScriptedPortKeeperKernel.CONTROL_PLANE)));
  }

  private static ControlPlaneMarker marker() {
    return ControlPlaneMarker.hold(RecordingHoldSocketBinding.opening(ScriptedPortKeeperKernel.MARKER),
        ScriptedPortKeeperKernel.CONTROL_PLANE, port -> new SandboxEstablishmentException("port " + port + " is held"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("refusals")
  void refusedStartKillsEveryVerifiedCarrierAndLeavesNoUnreapedIntermediateNoWatchAndNoKeeperLine(String refusal,
      Consumer<ScriptedPortKeeperKernel> script, String message, List<Integer> unverified) throws Exception {
    script.accept(kernel);

    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(message)
        .satisfies(thrown -> assertThat(thrown.getSuppressed())
            .isEmpty());
    assertThat(kernel.carryingTheNonce(nonce))
        .isEqualTo(unverified);
    assertThat(kernel.signals)
        .noneMatch(signal -> unverified.stream()
            .anyMatch(pid -> signal.startsWith(pid + " ")));
    assertThat(kernel.unreapedChild())
        .isFalse();
    assertThat(kernel.opened)
        .allSatisfy(events -> assertThat(events.closed.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
            .isTrue());
    assertThat(owner.metadata()
        .portKeeper())
        .isEmpty();
    assertThat(recordLines())
        .contains("port-keeper -");
  }

  private static void keeperTurnsZombie(ScriptedPortKeeperKernel scripted) {
    scripted.processes.get(ScriptedPortKeeperKernel.KEEPER).status = 5;
  }

  static Stream<Arguments> refusals() {
    return Stream.of(
        refusal("spawn errno", kernel -> kernel.spawnError = 12, "failed with errno 12"),
        refusal("intermediate status non-zero", kernel -> kernel.intermediateStatus = 256, "ended with status 256"),
        refusal("start deadline", kernel -> kernel.intermediateExits = false, "did not end within PT10S"),
        refusal("no match", kernel -> kernel.afterSpawn = scripted -> scripted.processes.remove(ScriptedPortKeeperKernel.KEEPER),
            "found 0 processes"),
        refusal("two matches", kernel -> kernel.afterSpawn = scripted -> scripted.carrier(4300, scripted.spawns.getFirst()
            .arguments()
            .getLast()), "found 2 processes"),
        unverified("uid differs", keeperShaped(process -> process.uid = 502), "runs as uid 502"),
        refusal("ppid not 1", keeperShaped(process -> process.ppid = 777), "has parent pid 777"),
        refusal("pgid not the intermediate", keeperShaped(process -> process.pgid = 778), "is in process group 778"),
        unverified("sandbox_check not 0", keeperShaped(process -> process.sandboxed = 1), "answered sandbox_check 1"),
        unverified("argv differs", keeperShaped(process -> process.arguments = process.arguments.map(MacOsPortKeeperTest::withExtra)),
            "carries other arguments"),
        unverified("exec path differs", keeperShaped(process -> process.executable = "/bin/sh"), "carries other arguments"),
        refusal("re-read differs", keeperShaped(process -> process.reads.addAll(List.of(process.token(), changed(process)))),
            "changed between two reads"),
        refusal("missing descriptor", keeperShaped(process -> process.descriptors.remove(8)), "holds descriptors [0, 1, 2, 7]"),
        refusal("extra descriptor", keeperShaped(process -> process.descriptors.put(9, ScriptedKeeperDescriptor.socket(0xA7,
            ScriptedPortKeeperKernel.PORT))), "holds descriptors [0, 1, 2, 7, 8, 9]"),
        refusal("soi_so mismatch", keeperShaped(process -> process.descriptors.put(8, ScriptedKeeperDescriptor.socket(0xBEEF,
            ScriptedPortKeeperKernel.PORT))), "descriptor 8 on another socket"),
        refusal("0-2 vnode not /dev/null", keeperShaped(process -> process.descriptors.put(1, new ScriptedKeeperDescriptor(
            MacOsPortKeeper.VNODE, 0, 0, "/dev/ttys001", ScriptedKeeperDescriptor.ANY))), "descriptor 1 on something other than /dev/null"),
        refusal("kqueue error", kernel -> kernel.watchError = 3, "exit watch failed with errno 3"),
        unverified("zombie after the watch", kernel -> kernel.onArm = MacOsPortKeeperTest::keeperTurnsZombie,
            "changed while its exit watch was set"),
        refusal("token changed after the watch", keeperShaped(process -> process.reads.addAll(List.of(process.token(),
            process.token(), changed(process)))), "changed while its exit watch was set"));
  }

  @Test
  void intermediateThatOutlivesTheStartWaitIsRefusedAfterPollingForTheWholeStartWait() {
    kernel.intermediateExits = false;

    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(kernel.calls)
        .filteredOn(call -> call.startsWith("park"))
        .hasSize(Math.toIntExact(TIMEOUTS.portKeeperStart()
            .dividedBy(TIMEOUTS.portKeeperReleasePoll())));
  }

  @ParameterizedTest
  @ValueSource(ints = {1, 0, -1})
  void spawnAnswerAtOrBelowOneNeverReachesSignalOrWait(int pid) {
    kernel.spawnPid = pid;

    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("posix_spawn of the macOS port keeper answered pid " + pid);
    assertThat(kernel.calls)
        .noneMatch(call -> call.startsWith("signal") || call.startsWith("wait") || call.equals("read " + pid));
  }

  @Test
  void releaseKillsTheRecordedKeeperByItsTokenAndLeavesNoCarrier() {
    MacOsPortKeeperToken started = keeper.spawn(target);

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .isEmpty();
    assertThat(kernel.signals)
        .containsExactly(started.pid() + " " + MacOsPortKeeper.KILL);
    assertThat(kernel.carryingTheNonce(nonce))
        .isEmpty();
    assertThat(watch.armed(started))
        .isFalse();
  }

  @Test
  void releaseKillsTheRecordedKeeperByItsLineWhenTheScanCannotReadItsArguments() {
    MacOsPortKeeperToken started = keeper.spawn(target);
    kernel.processes.get(started.pid()).arguments = Optional.empty();

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.signals)
        .containsExactly(started.pid() + " " + MacOsPortKeeper.KILL);
    assertThat(kernel.processes)
        .doesNotContainKey(started.pid());
    assertThat(left)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("unendedLineKeepers")
  void releaseCountsTheRecordedKeeperItCouldNotEndWhenTheScanCannotReadItsArguments(String how,
      Consumer<ScriptedKeeperProcess> unended) {
    MacOsPortKeeperToken started = keeper.spawn(target);
    ScriptedKeeperProcess process = kernel.processes.get(started.pid());
    process.arguments = Optional.empty();
    unended.accept(process);

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.signals)
        .containsExactly(started.pid() + " " + MacOsPortKeeper.KILL);
    assertThat(left)
        .containsExactly(started);
  }

  static Stream<Arguments> unendedLineKeepers() {
    Consumer<ScriptedKeeperProcess> refused = process -> process.signalRefusal = 1;
    Consumer<ScriptedKeeperProcess> outlives = process -> process.survivesKill = true;
    return Stream.of(Arguments.of("KILL answers EPERM", refused), Arguments.of("KILL does not end it within K", outlives));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("unverifiableCarriers")
  void releaseSendsNoSignalToNonceCarrierItCannotVerify(String which, Consumer<ScriptedKeeperProcess> shape) {
    ScriptedKeeperProcess carrier = kernel.carrier(4500, nonce);
    shape.accept(carrier);

    keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.carryingTheNonce(nonce))
        .containsExactly(4500);
    assertThat(kernel.signals)
        .isEmpty();
  }

  static Stream<Arguments> unverifiableCarriers() {
    return Stream.of(carrierShaped("sandboxed with the exact argv", process -> process.sandboxed = 1),
        carrierShaped("uid 502 with the exact argv", process -> process.uid = 502),
        carrierShaped("a zombie with the exact argv", process -> process.status = 5),
        carrierShaped("exec path /bin/sh with argv[0] /usr/bin/perl", process -> process.executable = "/bin/sh"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("undecidedCandidates")
  void releaseListsEveryCandidateWhoseAnswerIsOutsideTheClosedSetOfDefiniteAnswers(String which,
      Consumer<ScriptedKeeperProcess> shape) {
    shape.accept(kernel.carrier(4500, nonce));

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .extracting(MacOsPortKeeperToken::pid)
        .containsExactly(4500);
  }

  static Stream<Arguments> undecidedCandidates() {
    return Stream.of(carrierShaped("argument read empty", process -> process.arguments = Optional.empty()),
        carrierShaped("identity read EPERM with 0 bytes", process -> process.readRefusal = 1),
        carrierShaped("identity re-read EPERM with 0 bytes", process -> {
          process.readRefusal = 1;
          process.readsBeforeRefusal = 1;
        }),
        carrierShaped("sandbox_check -1", process -> process.sandboxed = -1),
        carrierShaped("other arguments and a changed re-read", process -> {
          process.arguments = process.arguments.map(MacOsPortKeeperTest::withExtra);
          process.reads.addAll(List.of(process.token(), changed(process), process.token(), changed(process)));
        }),
        carrierShaped("exact arguments and a changed re-read", process -> process.reads.addAll(List.of(process.token(),
            changed(process), process.token(), changed(process)))));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("decidedCandidates")
  void releaseLeavesOutOnlyTheClosedSetOfDefiniteAnswers(String which, Consumer<ScriptedKeeperProcess> shape) {
    shape.accept(kernel.carrier(4500, nonce));

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .isEmpty();
    assertThat(kernel.signals)
        .isEmpty();
  }

  static Stream<Arguments> decidedCandidates() {
    return Stream.of(carrierShaped("listed, then ESRCH", process -> process.gone = true),
        carrierShaped("a zombie", process -> process.status = 5),
        carrierShaped("uid 502", process -> process.uid = 502),
        carrierShaped("sandbox_check 1", process -> process.sandboxed = 1),
        carrierShaped("other arguments with an equal re-read", process -> process.arguments = process.arguments.map(
            MacOsPortKeeperTest::withExtra)),
        carrierShaped("exec path /bin/sh with an equal re-read", process -> process.executable = "/bin/sh"));
  }

  @Test
  void releaseListsTheLineKeeperWhoseIdentityReadAnswersEpermWithNoBytes() {
    ScriptedKeeperProcess lineKeeper = new ScriptedKeeperProcess(4600, 1, 4600);
    lineKeeper.readRefusal = 1;
    lineKeeper.unlisted = true;
    kernel.processes.put(lineKeeper.pid, lineKeeper);
    owner.withPortKeeper(new MacOsPortKeeperRecord(lineKeeper.pid, ScriptedPortKeeperKernel.UID, 94_600, 1,
        ScriptedPortKeeperKernel.BOOT));

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .containsExactly(new MacOsPortKeeperToken(4600, ScriptedPortKeeperKernel.UID, 94_600, 1, 1, 0));
    assertThat(kernel.signals)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("staleLines")
  void sameBootLineWhosePidNowHasAnotherIdentitySendsNoSignal(String which,
      Function<MacOsPortKeeperToken, MacOsPortKeeperRecord> line) {
    ScriptedKeeperProcess reused = new ScriptedKeeperProcess(4700, 1, 4700);
    reused.arguments = Optional.of(List.of(MacOsPortKeeper.PERL, "-e", "1"));
    kernel.processes.put(reused.pid, reused);
    owner.withPortKeeper(line.apply(reused.token()));

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.signals)
        .isEmpty();
    assertThat(left)
        .isEmpty();
  }

  static Stream<Arguments> staleLines() {
    return Stream.of(staleLine("another uid", now -> new MacOsPortKeeperRecord(now.pid(), now.uid() + 1, now.uniqueId(),
            now.version(), ScriptedPortKeeperKernel.BOOT)),
        staleLine("another unique ID", now -> new MacOsPortKeeperRecord(now.pid(), now.uid(), now.uniqueId() + 1, now.version(),
            ScriptedPortKeeperKernel.BOOT)),
        staleLine("another pid version", now -> new MacOsPortKeeperRecord(now.pid(), now.uid(), now.uniqueId(), now.version() + 1,
            ScriptedPortKeeperKernel.BOOT)));
  }

  @Test
  void readThatAnswersEpermForThePidTheLineNamesKeepsThatPidInWhatIsLeftAndReleaseStillKillsTheNonceCarrier() {
    ScriptedKeeperProcess other = new ScriptedKeeperProcess(4600, 1, 4600);
    other.uid = 502;
    other.readRefusal = 1;
    kernel.processes.put(other.pid, other);
    owner.withPortKeeper(new MacOsPortKeeperRecord(other.pid, ScriptedPortKeeperKernel.UID, 94_600, 1,
        ScriptedPortKeeperKernel.BOOT));
    kernel.carrier(4500, nonce);

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.signals)
        .containsExactly("4500 " + MacOsPortKeeper.KILL);
    assertThat(kernel.carryingTheNonce(nonce))
        .isEmpty();
    assertThat(left)
        .containsExactly(new MacOsPortKeeperToken(other.pid, ScriptedPortKeeperKernel.UID, 94_600, 1, 1, 0));
  }

  @Test
  void readThatFailsWithAnotherErrnoStillThrowsFromRelease() {
    ScriptedKeeperProcess failing = new ScriptedKeeperProcess(4600, 1, 4600);
    failing.readRefusal = 5;
    kernel.processes.put(failing.pid, failing);

    assertThatThrownBy(() -> keeper.release(TestEndProofs.confirmed(target)))
        .isInstanceOf(PortKeeperReadRefused.class)
        .hasMessage("Cannot read the macOS process identity of pid 4600: bytes=0 errno=5");
    failing.readRefusal = 0;
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("shortRefusedReads")
  void readRefusedWithBytesAndEpermForTheLiveLineKeeperKeepsItInWhatIsLeft(String when, Consumer<ScriptedKeeperProcess> refusing,
      int kills) {
    MacOsPortKeeperToken started = keeper.spawn(target);
    ScriptedKeeperProcess process = kernel.processes.get(started.pid());
    refusing.accept(process);

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .containsExactly(started);
    assertThat(kernel.signals)
        .isEqualTo(Collections.nCopies(kills, started.pid() + " " + MacOsPortKeeper.KILL));
    process.readRefusal = 0;
    process.survivesKill = false;
  }

  static Stream<Arguments> shortRefusedReads() {
    Consumer<ScriptedKeeperProcess> fromTheFirstRead = MacOsPortKeeperTest::refuseWith96BytesAndEperm;
    Consumer<ScriptedKeeperProcess> afterItsKill = process -> {
      process.survivesKill = true;
      process.onKill = MacOsPortKeeperTest::refuseWith96BytesAndEperm;
    };
    return Stream.of(Arguments.of("from the first read", fromTheFirstRead, 0), Arguments.of("after its KILL", afterItsKill, 1));
  }

  private static void refuseWith96BytesAndEperm(ScriptedKeeperProcess process) {
    process.readRefusal = 1;
    process.readRefusalBytes = 96;
  }

  @Test
  void releaseCountsAnUnreapedIntermediateWhoseArgumentsTheScanCannotRead() {
    kernel.intermediateExits = false;
    kernel.afterSpawn = scripted -> {
      ScriptedKeeperProcess intermediate = scripted.processes.get(ScriptedPortKeeperKernel.INTERMEDIATE);
      intermediate.survivesKill = true;
      intermediate.arguments = Optional.empty();
    };
    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("did not end within");
    ScriptedKeeperProcess intermediate = kernel.processes.get(ScriptedPortKeeperKernel.INTERMEDIATE);

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .containsExactly(intermediate.token());
    assertThat(kernel.unreapedChild())
        .isTrue();
    intermediate.survivesKill = false;
  }

  @Test
  void releaseWithAnotherSessionsProofRefusesBeforeAnyKernelCallAndLeavesThisKeeperArmed() throws Exception {
    MacOsPortKeeperToken started = keeper.spawn(target);
    List<String> before = List.copyOf(kernel.calls);
    MacOsSessionOwner other = anotherOwner();
    try {
      assertThatThrownBy(() -> keeper.release(TestEndProofs.confirmed(new TestSessionTarget(other))))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("this macOS port keeper belongs to another session's target");
    } finally {
      TestSessions.release(other);
    }

    assertThat(kernel.calls)
        .isEqualTo(before);
    assertThat(watch.armed(started))
        .isTrue();
  }

  @Test
  void releaseWithAnotherSessionsProofLeavesThisKeepersUnreapedIntermediateUntouched() throws Exception {
    kernel.intermediateExits = false;
    kernel.afterSpawn = scripted -> scripted.processes.get(ScriptedPortKeeperKernel.INTERMEDIATE).survivesKill = true;
    assertThatThrownBy(() -> keeper.spawn(target))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("did not end within");
    List<String> before = List.copyOf(kernel.calls);
    MacOsSessionOwner other = anotherOwner();
    try {
      assertThatThrownBy(() -> keeper.release(TestEndProofs.confirmed(new TestSessionTarget(other))))
          .isInstanceOf(IllegalArgumentException.class);
    } finally {
      TestSessions.release(other);
    }

    assertThat(kernel.calls)
        .isEqualTo(before);
    assertThat(kernel.unreapedChild())
        .isTrue();
    kernel.processes.get(ScriptedPortKeeperKernel.INTERMEDIATE).survivesKill = false;
  }

  @Test
  void releaseWithNoPortKeeperLineStillKillsEveryCarrierOfTheNonce() {
    MacOsPortKeeperToken carrier = kernel.carrier(4500, nonce)
        .token();

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(owner.metadata()
        .portKeeper())
        .isEmpty();
    assertThat(kernel.signals)
        .containsExactly(carrier.pid() + " " + MacOsPortKeeper.KILL);
    assertThat(left)
        .isEmpty();
  }

  @Test
  void releaseOnAnotherBootSendsNoSignal() {
    kernel.carrier(4500, nonce);
    owner.withPortKeeper(new MacOsPortKeeperRecord(4500, ScriptedPortKeeperKernel.UID, 94_500, 1, UUID.fromString(
        "0e1d2c3b-4a59-6877-8695-a4b3c2d1e0f9")));

    keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.calls)
        .noneMatch(call -> call.startsWith("signal"));
  }

  @Test
  void pidReusedBetweenTheFirstReadAndTheArgumentCheckGetsNoSignal() {
    ScriptedKeeperProcess reused = kernel.carrier(4500, nonce);
    reused.reads.addAll(List.of(reused.token(), changed(reused)));

    keeper.release(TestEndProofs.confirmed(target));

    assertThat(kernel.signals)
        .isEmpty();
  }

  @Test
  void keeperThatOutlivesTheReleaseWaitIsReportedAfterPollingForTheWholeWait() {
    kernel.keeperShape = process -> process.survivesKill = true;
    MacOsPortKeeperToken started = keeper.spawn(target);

    List<MacOsPortKeeperToken> left = keeper.release(TestEndProofs.confirmed(target));

    assertThat(left)
        .containsExactly(started);
    assertThat(kernel.calls)
        .filteredOn(call -> call.startsWith("park"))
        .hasSize(Math.toIntExact(TIMEOUTS.portKeeperRelease()
            .dividedBy(TIMEOUTS.portKeeperReleasePoll())))
        .containsOnly("park " + TIMEOUTS.portKeeperReleasePoll()
            .toNanos());
  }

  @Test
  void releaseOfNullThrowsAndTouchesNothing() {
    assertThatThrownBy(() -> keeper.release(null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("proof must not be null");
    assertThat(kernel.calls)
        .isEmpty();
  }

  @Test
  void watchThreadEndsOnceTheLastArmedKeeperIsReleased() throws Exception {
    keeper.spawn(target);
    ScriptedPortKeeperEvents events = kernel.opened.getFirst();
    boolean endedWhileArmed = events.closed.getCount() == 0;

    keeper.release(TestEndProofs.confirmed(target));

    assertThat(endedWhileArmed)
        .isFalse();
    assertThat(events.closed.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(delivered())
        .isEmpty();
  }

  @Test
  void exitWhileArmedReportsOneLostLineAndEndsTheWatch() throws Exception {
    MacOsPortKeeperToken started = keeper.spawn(target);
    ScriptedPortKeeperEvents events = kernel.opened.getFirst();

    events.exit(started);
    events.exit(started);

    assertThat(events.closed.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(delivered())
        .singleElement()
        .asString()
        .startsWith("macOS port keeper pid 4101 unique ID 94101 ended at monotonic ")
        .endsWith(" ns while it held its session's ports");
    assertThat(watch.armed(started))
        .isFalse();
  }

  @Test
  void throwingConsumerOfOneSessionLeavesTheOtherSessionsKeeperArmedAndWatchedAndNoConsumerRunsOnTheWatchThread()
      throws Exception {
    CountDownLatch handedOn = new CountDownLatch(1);
    List<Throwable> unattended = new CopyOnWriteArrayList<>();
    SessionOutbox throwing = deliveringTo(line -> {
      throw new IllegalStateException("the consumer of session A failed on " + line);
    }, failure -> {
      unattended.add(failure);
      handedOn.countDown();
    });
    List<String> otherLines = new CopyOnWriteArrayList<>();
    CountDownLatch otherDelivered = new CountDownLatch(1);
    SessionOutbox other = deliveringTo(line -> {
      otherLines.add(line);
      otherDelivered.countDown();
    }, defects::add);
    MacOsPortKeeperToken first = new MacOsPortKeeperToken(4201, ScriptedPortKeeperKernel.UID, 94_201, 1, 1, 4200);
    MacOsPortKeeperToken second = new MacOsPortKeeperToken(4301, ScriptedPortKeeperKernel.UID, 94_301, 1, 1, 4300);
    assertThat(List.of(watch.arm(first, throwing, () -> {}), watch.arm(second, other, () -> {})))
        .containsOnly(0);
    ScriptedPortKeeperEvents events = kernel.opened.getFirst();

    events.exit(first);
    assertThat(handedOn.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    boolean secondArmed = watch.armed(second);
    events.exit(second);

    assertThat(unattended)
        .singleElement()
        .extracting(Throwable::getMessage)
        .asString()
        .startsWith("the consumer of session A failed on macOS port keeper pid 4201 unique ID 94201 ended at monotonic ");
    assertThat(secondArmed)
        .isTrue();
    assertThat(otherDelivered.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(otherLines)
        .singleElement()
        .asString()
        .startsWith("macOS port keeper pid 4301 unique ID 94301 ended at monotonic ");
    assertThat(events.closed.await(WATCH_END_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(consumerThreads)
        .hasSize(2)
        .doesNotContain(WATCH_THREAD);
  }

  private static Arguments refusal(String name, Consumer<ScriptedPortKeeperKernel> script, String message) {
    return Arguments.of(name, script, message, List.of());
  }

  private static Arguments unverified(String name, Consumer<ScriptedPortKeeperKernel> script, String message) {
    return Arguments.of(name, script, message, List.of(ScriptedPortKeeperKernel.KEEPER));
  }

  private static Arguments carrierShaped(String name, Consumer<ScriptedKeeperProcess> shape) {
    return Arguments.of(name, shape);
  }

  private static Arguments staleLine(String name, Function<MacOsPortKeeperToken, MacOsPortKeeperRecord> line) {
    return Arguments.of(name, line);
  }

  private SessionOutbox deliveringTo(Consumer<String> consumer, Consumer<Throwable> unattended) {
    SessionOutbox delivering = new SessionOutbox(line -> {
      consumerThreads.add(Thread.currentThread()
          .getName());
      consumer.accept(line);
    }, TIMEOUTS.diagnosticsStall(), new OutboxSeams(OutboxClock.SYSTEM, drain -> {
      drainer = Thread.ofVirtual()
          .name("drainer")
          .uncaughtExceptionHandler((_, failure) -> unattended.accept(failure))
          .unstarted(drain);
      return drainer;
    }, failures -> Thread.ofVirtual()
        .name("failure")
        .unstarted(() -> {
          try {
            failures.run();
          } catch (Throwable failure) {
            unattended.accept(failure);
          }
        }), _ -> {}, _ -> {}, defects::add));
    delivering.handOver();
    return delivering;
  }

  private List<String> delivered() throws InterruptedException {
    outbox.torndown();
    assertThat(drainer.join(Duration.ofSeconds(WATCH_END_SECONDS)))
        .isTrue();
    return lines;
  }

  private MacOsSessionOwner anotherOwner() throws Exception {
    Path parent = Files.createDirectory(temporary.resolve("other"));
    return TestOwners.create(TestSessionRoots.newSession(parent, new StubDirectoryAcl())
        .path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
  }

  private static Consumer<ScriptedPortKeeperKernel> keeperShaped(Consumer<ScriptedKeeperProcess> shape) {
    return kernel -> kernel.keeperShape = shape;
  }

  private static MacOsPortKeeperToken changed(ScriptedKeeperProcess process) {
    return new MacOsPortKeeperToken(process.pid, process.uid, process.uniqueId + 1, process.version + 1, process.ppid,
        process.pgid);
  }

  private static List<String> withExtra(List<String> arguments) {
    List<String> extended = new ArrayList<>(arguments);
    extended.add("extra");
    return extended;
  }

  private List<String> recordLines() throws Exception {
    return new String(Files.readAllBytes(directory.path()
        .resolve(MacOsSessionMetadata.FILE_NAME)), StandardCharsets.UTF_8)
        .lines()
        .toList();
  }
}
