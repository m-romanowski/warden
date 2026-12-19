package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsSessionRootLaunchTest {

  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(30);
  private static final Duration SHORTEST = Duration.ofSeconds(1);
  private static final Duration RECLAIM = Duration.ofSeconds(3);
  private static final Duration REAP_FLOOR = Duration.ofSeconds(3);
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withAbandonedSessionReclaim(RECLAIM);
  private static final String STARTED = "started";
  private static final String LEFT_FOR_LATER = "Left abandoned macOS session ";
  private static final String RECLAIMED = "Reclaimed abandoned macOS session ";
  private static final String UNDELETED = "Cannot delete the directory of reclaimed macOS session ";
  private static final int LAUNCHES = 16;

  private final AtomicInteger requests = new AtomicInteger();
  private final AtomicBoolean unconfirmed = new AtomicBoolean(true);
  private final TestShutdownHooks hooks = new TestShutdownHooks();

  @TempDir
  private Path temporary;

  @Test
  void secondLaunchWaitsAtTheRootLockUntilTheFirstHasPublishedItsRecord() throws Exception {
    List<String> steps = new CopyOnWriteArrayList<>();
    CountDownLatch firstInPhaseOne = new CountDownLatch(1);
    CountDownLatch secondWaited = new CountDownLatch(1);
    MacOsLaunchServices services = services()
        .rootSteps(step -> {
          String launch = Thread.currentThread()
              .getName();
          steps.add(launch + " " + step);
          if (launch.equals("first") && step == MacOsSessionRootStep.PHASE_ONE) {
            firstInPhaseOne.countDown();
            await(secondWaited);
          }
          if (launch.equals("second") && step == MacOsSessionRootStep.WAITED) {
            secondWaited.countDown();
          }
        });
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    Thread first = launching("first", services, request(TIMEOUTS, Optional.empty()), outcomes);
    boolean firstPaused = firstInPhaseOne.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    Thread second = launching("second", services, request(TIMEOUTS, Optional.empty()), outcomes);
    first.join(PROTOCOL_LIMIT.toMillis());
    second.join(PROTOCOL_LIMIT.toMillis());

    assertThat(firstPaused)
        .isTrue();
    assertThat(steps.subList(0, 3))
        .containsExactly("first PHASE_ONE", "second WAITED", "first PUBLISHED");
    assertThat(steps)
        .containsExactlyInAnyOrder("first PHASE_ONE", "second WAITED", "first PUBLISHED", "first RELEASED", "second PHASE_ONE",
            "second PUBLISHED", "second RELEASED");
    assertThat(steps.stream()
        .filter(step -> step.startsWith("second "))
        .toList())
        .containsExactly("second WAITED", "second PHASE_ONE", "second PUBLISHED", "second RELEASED");
    assertThat(outcomes.values())
        .hasSize(2)
        .allSatisfy(thrown -> assertThat(thrown)
            .hasMessage(STARTED));
  }

  @Test
  void launchThatOutwaitsItsRootWaitRefusesNamingTheRootLock() throws Exception {
    CountDownLatch firstInPhaseOne = new CountDownLatch(1);
    CountDownLatch secondDone = new CountDownLatch(1);
    MacOsLaunchServices services = services()
        .rootSteps(step -> {
          if (Thread.currentThread()
              .getName()
              .equals("first") && step == MacOsSessionRootStep.PHASE_ONE) {
            firstInPhaseOne.countDown();
            await(secondDone);
          }
        });
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    Thread first = launching("first", services, request(TIMEOUTS, Optional.empty()), outcomes);
    Throwable refused;
    try {
      assertThat(firstInPhaseOne.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS))
          .isTrue();
      refused = catchThrowable(() -> launcher(services, _ -> {})
          .launch(request(TIMEOUTS.withSessionRootWait(SHORTEST), Optional.empty())));
    } finally {
      secondDone.countDown();
      first.join(PROTOCOL_LIMIT.toMillis());
    }

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Another launch held the macOS session root lock " + parent()
            .resolve(MacOsSessionRootLock.FILE_NAME)
            + " for the whole PT1S this launch may wait for it, so warden refuses this launch");
    assertThat(outcomes.get("first"))
        .hasMessage(STARTED);
  }

  @Test
  void theRootLockStaysOnePrivateFileAcrossLaunches() throws Exception {
    List<Object> inodes = new ArrayList<>();
    for (int launch = 0; launch < 2; launch++) {
      assertThat(catchThrowable(() -> launcher(services(), _ -> {}).launch(request(TIMEOUTS, Optional.empty()))))
          .hasMessage(STARTED);
      inodes.add(Files.getAttribute(parent()
          .resolve(MacOsSessionRootLock.FILE_NAME), "unix:ino", LinkOption.NOFOLLOW_LINKS));
    }

    assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(parent().resolve(MacOsSessionRootLock.FILE_NAME),
        LinkOption.NOFOLLOW_LINKS)))
        .isEqualTo("rw-------");
    assertThat(inodes.getLast())
        .isEqualTo(inodes.getFirst());
  }

  @Test
  void anUnconfirmedAbandonedSessionsProxyPortIsSkippedAndBothItsPortsRefuseaHintedLaunch() throws Exception {
    int proxy = freePort();
    int controlPlane = freePort();
    final Path abandoned = abandoned(Optional.of(new MacOsSessionPorts(proxy, OptionalInt.of(controlPlane))));
    List<Integer> offered = new CopyOnWriteArrayList<>();
    MacOsLaunchServices services = services()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, unconfirmed::get))
        .proxyPortForAttempt(attempt -> attempt == 0 ? proxy : 0);
    AtomicReference<String> proxyUrl = new AtomicReference<>();

    Throwable unhinted = catchThrowable(() -> launcher(services, _ -> {}, (url, _) -> {
      proxyUrl.set(url);
      throw new IllegalStateException(STARTED);
    })
        .launch(request(TIMEOUTS, Optional.empty())));
    offered.add(URI.create(proxyUrl.get())
        .getPort());
    Throwable onItsProxy = catchThrowable(() -> launcher(services, _ -> {})
        .launch(request(TIMEOUTS, Optional.of(proxy))));
    Throwable onItsControlPlane = catchThrowable(() -> launcher(services, _ -> {})
        .launch(request(TIMEOUTS, Optional.of(controlPlane))));

    assertThat(unhinted)
        .hasMessage(STARTED);
    assertThat(offered)
        .singleElement()
        .isNotEqualTo(proxy);
    for (Map.Entry<Integer, Throwable> refused : Map.of(proxy, onItsProxy, controlPlane, onItsControlPlane)
        .entrySet()) {
      assertHeldByTheRecord(refused.getValue(), refused.getKey(), abandoned);
    }
    assertThat(abandoned.resolve(MacOsSessionMetadata.FILE_NAME))
        .exists();
  }

  @Test
  void phaseOneLinesReachTheSinkOnlyAfterTheRootLockIsReleased() throws Exception {
    Path abandoned = abandoned(Optional.empty());
    String reclaimed = "Reclaimed abandoned macOS session " + abandoned.getFileName();
    CountDownLatch secondReleased = new CountDownLatch(1);
    List<String> secondSteps = new CopyOnWriteArrayList<>();
    MacOsLaunchServices secondServices = services()
        .rootSteps(step -> {
          secondSteps.add(step.name());
          if (step == MacOsSessionRootStep.RELEASED) {
            secondReleased.countDown();
          }
        });
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    List<Boolean> releasedWhileTheFirstSinkWaited = new CopyOnWriteArrayList<>();
    Consumer<String> firstSink = line -> {
      if (line.equals(reclaimed)) {
        Thread second = launching("second", secondServices, request(TIMEOUTS.withSessionRootWait(SHORTEST), Optional.empty()),
            outcomes);
        releasedWhileTheFirstSinkWaited.add(await(secondReleased));
        join(second);
      }
    };

    Throwable first = catchThrowable(() -> launcher(services(), firstSink)
        .launch(request(TIMEOUTS, Optional.empty())));

    assertThat(first)
        .hasMessage(STARTED);
    assertThat(releasedWhileTheFirstSinkWaited)
        .containsExactly(true);
    assertThat(secondSteps)
        .containsExactly("PHASE_ONE", "PUBLISHED", "RELEASED");
    assertThat(outcomes.get("second"))
        .hasMessage(STARTED);
  }

  @Test
  void phaseOneLinesOfaLaunchThatFailsUnderTheRootLockReachTheSinkOnlyAfterItsRelease() throws Exception {
    Path abandoned = abandoned(Optional.empty());
    String reclaimed = "Reclaimed abandoned macOS session " + abandoned.getFileName();
    Error seam = new Error("the published step seam failed");
    AtomicBoolean failed = new AtomicBoolean();
    MacOsLaunchServices firstServices = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.PUBLISHED && failed.compareAndSet(false, true)) {
            throw seam;
          }
        });
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    MacOsLaunchServices secondServices = services();
    Consumer<String> firstSink = line -> {
      if (line.equals(reclaimed)) {
        join(launching("second", secondServices, request(TIMEOUTS.withSessionRootWait(SHORTEST), Optional.empty()), outcomes));
      }
    };

    Throwable first = catchThrowable(() -> launcher(firstServices, firstSink)
        .launch(request(TIMEOUTS, Optional.empty())));

    assertThat(first)
        .isSameAs(seam);
    assertThat(outcomes.get("second"))
        .hasMessage(STARTED);
  }

  @Test
  void ofSixteenParallelLaunchesOnlyThePhaseOneThatTookTheRootLockAtOnceReapsAnAbandonedSessionAndTheWaitedOnesAvoidItsPorts()
      throws Exception {
    int proxy = freePort();
    int controlPlane = freePort();
    final Path abandoned = abandoned(Optional.of(new MacOsSessionPorts(proxy, OptionalInt.of(controlPlane))));
    CountDownLatch othersWaited = new CountDownLatch(LAUNCHES - 1);
    CountDownLatch reaperInPhaseOne = new CountDownLatch(1);
    Set<Thread> inPhaseOne = ConcurrentHashMap.newKeySet();
    AtomicInteger reaps = new AtomicInteger();
    MacOsLaunchServices services = services()
        .rootSteps(step -> {
          switch (step) {
            case WAITED -> othersWaited.countDown();
            case PHASE_ONE -> {
              inPhaseOne.add(Thread.currentThread());
              reaperInPhaseOne.countDown();
            }
            case PUBLISHED -> inPhaseOne.remove(Thread.currentThread());
            default -> {
            }
          }
        })
        .payloadEnds(end -> {
          if (!inPhaseOne.contains(Thread.currentThread())) {
            return end;
          }
          reaps.incrementAndGet();
          return new UnconfirmedAfter(othersWaited);
        })
        .proxyPortForAttempt(attempt -> attempt == 0 ? proxy : 0);
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    List<Integer> offered = new CopyOnWriteArrayList<>();
    List<Thread> launches = new ArrayList<>();
    launches.add(launching("launch-0", services, request(TIMEOUTS, Optional.empty()), outcomes, offered));
    final boolean reaperStarted = await(reaperInPhaseOne);
    IntStream.range(1, LAUNCHES - 1)
        .mapToObj(index -> launching("launch-" + index, services, request(TIMEOUTS, Optional.empty()), outcomes, offered))
        .forEach(launches::add);
    launches.add(launching("hinted", services, request(TIMEOUTS, Optional.of(controlPlane)), outcomes, offered));
    for (Thread launch : launches) {
      launch.join(PROTOCOL_LIMIT.toMillis());
    }
    System.out.println("RL-4 offered " + offered + " outcomes " + outcomes);

    assertThat(reaperStarted)
        .isTrue();
    assertThat(othersWaited.getCount())
        .isZero();
    assertThat(reaps)
        .hasValue(1);
    assertThat(outcomes)
        .hasSize(LAUNCHES);
    assertThat(outcomes.entrySet())
        .filteredOn(outcome -> !outcome.getKey()
            .equals("hinted"))
        .allSatisfy(outcome -> assertThat(outcome.getValue())
            .hasMessage(STARTED));
    assertHeldByTheRecord(outcomes.get("hinted"), controlPlane, abandoned);
    assertThat(offered)
        .hasSize(LAUNCHES - 1)
        .doesNotContain(proxy);
    assertThat(abandoned.resolve(MacOsSessionMetadata.FILE_NAME))
        .exists();
    assertThat(TestLeases.answer(abandoned))
        .isEqualTo("ACQUIRED");
  }

  @Test
  void reclaimConfirmsEachAbandonedSessionsEndWithinTheReclaimBudgetAndNotTheGracefulShutdown() throws Exception {
    final Path abandoned = abandoned(Optional.empty());
    Set<Thread> inPhaseOne = ConcurrentHashMap.newKeySet();
    List<Long> confirmWithin = new CopyOnWriteArrayList<>();
    MacOsLaunchServices services = services()
        .rootSteps(step -> {
          switch (step) {
            case PHASE_ONE -> inPhaseOne.add(Thread.currentThread());
            case PUBLISHED -> inPhaseOne.remove(Thread.currentThread());
            default -> {
            }
          }
        })
        .payloadEnds(end -> inPhaseOne.contains(Thread.currentThread()) ? new RecordingDeadline(end, confirmWithin) : end);
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofSeconds(60))
        .withAbandonedSessionReclaim(Duration.ofSeconds(5));

    Throwable thrown = catchThrowable(() -> launcher(services, _ -> {})
        .launch(request(timeouts, Optional.empty())));
    System.out.println("REAP BUDGET confirm deadlines in nanos " + confirmWithin);

    assertThat(thrown)
        .hasMessage(STARTED);
    assertThat(confirmWithin)
        .isNotEmpty()
        .allSatisfy(within -> assertThat(within)
            .isPositive()
            .isLessThanOrEqualTo(Duration.ofSeconds(5)
                .plus(REAP_FLOOR)
                .toNanos()));
    assertThat(abandoned)
        .doesNotExist();
  }

  @Test
  void phaseOneThatSpentItsBudgetLeavesTheNextAbandonedSessionWithItsProxyPortAvoidedAndItsPortsHeld() throws Exception {
    Map<String, MacOsSessionPorts> ports = new ConcurrentHashMap<>();
    List<Path> abandoned = new ArrayList<>();
    for (int each = 0; each < 3; each++) {
      MacOsSessionPorts held = new MacOsSessionPorts(freePort(), OptionalInt.of(freePort()));
      Path directory = abandoned(Optional.of(held));
      abandoned.add(directory);
      ports.put(directory.getFileName()
          .toString(), held);
    }
    AtomicLong clock = new AtomicLong();
    List<Long> advances = List.of(RECLAIM.minusMillis(1)
        .toNanos(), Duration.ofMillis(2)
        .toNanos());
    AtomicInteger reaped = new AtomicInteger();
    Set<Thread> inPhaseOne = ConcurrentHashMap.newKeySet();
    List<List<Long>> confirmWithin = List.of(new CopyOnWriteArrayList<>(), new CopyOnWriteArrayList<>());
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicReference<String> left = new AtomicReference<>();
    List<Integer> offered = new CopyOnWriteArrayList<>();
    MacOsLaunchServices services = services()
        .reclaimClock(clock::get)
        .rootSteps(step -> {
          switch (step) {
            case PHASE_ONE -> inPhaseOne.add(Thread.currentThread());
            case PUBLISHED -> inPhaseOne.remove(Thread.currentThread());
            default -> {
            }
          }
        })
        .payloadEnds(end -> {
          if (!inPhaseOne.contains(Thread.currentThread())) {
            return end;
          }
          int index = reaped.getAndIncrement();
          if (index >= advances.size()) {
            return end;
          }
          clock.addAndGet(advances.get(index));
          return new RecordingDeadline(end, confirmWithin.get(index));
        })
        .proxyPortForAttempt(attempt -> attempt == 0 ? Optional.ofNullable(left.get())
            .map(ports::get)
            .map(MacOsSessionPorts::proxy)
            .orElse(0) : 0);
    Consumer<String> sink = line -> {
      lines.add(line);
      if (line.startsWith(LEFT_FOR_LATER)) {
        left.set(line.substring(LEFT_FOR_LATER.length(), line.indexOf(' ', LEFT_FOR_LATER.length())));
      }
    };

    Throwable first = catchThrowable(() -> launcher(services, sink, (url, _) -> {
      offered.add(URI.create(url)
          .getPort());
      throw new IllegalStateException(STARTED);
    })
        .launch(request(TIMEOUTS, Optional.empty())));
    System.out.println("BUDGET SPENT lines " + lines + " confirm within " + confirmWithin + " offered " + offered);

    assertThat(first)
        .hasMessage(STARTED);
    assertThat(lines)
        .filteredOn(line -> line.startsWith(LEFT_FOR_LATER))
        .singleElement()
        .isEqualTo(LEFT_FOR_LATER + left.get() + " for a later launch, because this launch spent its abandonedSessionReclaim of "
            + RECLAIM + ", and keeps its ports from this launch");
    MacOsSessionPorts leftPorts = ports.get(left.get());
    final Throwable hinted = catchThrowable(() -> launcher(services()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, unconfirmed::get)), _ -> {})
        .launch(request(TIMEOUTS, Optional.of(leftPorts.controlPlane()
            .orElseThrow()))));
    assertThat(reaped.get())
        .isEqualTo(2);
    assertThat(confirmWithin.get(1))
        .isNotEmpty()
        .allSatisfy(within -> assertThat(within)
            .isLessThanOrEqualTo(Duration.ofMillis(1)
                .toNanos()));
    assertThat(abandoned)
        .filteredOn(directory -> !directory.getFileName()
            .toString()
            .equals(left.get()))
        .hasSize(2)
        .allSatisfy(directory -> assertThat(directory)
            .doesNotExist());
    assertThat(offered)
        .singleElement()
        .isNotEqualTo(leftPorts.proxy());
    Path leftDirectory = parent()
        .resolve(left.get());
    int leftControlPlane = leftPorts.controlPlane()
        .orElseThrow();
    assertHeldByTheRecord(hinted, leftControlPlane, leftDirectory);
    assertThat(TestLeases.answer(leftDirectory))
        .isEqualTo("ACQUIRED");
  }

  @Test
  void keeperReleaseOfaReclaimedSessionEndsWithinThePhaseOneBudgetSoaWaitingLaunchTakesTheRootLock() throws Exception {
    Path abandoned = abandoned(Optional.empty());
    String nonce = MacOsSessionMetadata.decode(abandoned, Files.readAllBytes(abandoned.resolve(MacOsSessionMetadata.FILE_NAME)),
            new StubDirectoryAcl())
        .nonce()
        .orElseThrow();
    CountDownLatch freed = new CountDownLatch(1);
    Set<Thread> inPhaseOne = ConcurrentHashMap.newKeySet();
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    AtomicReference<Thread> second = new AtomicReference<>();
    MacOsLaunchServices secondServices = services();
    SandboxTimeouts secondTimeouts = TIMEOUTS.withSessionRootWait(PROTOCOL_LIMIT);
    List<Duration> keeperReleases = new CopyOnWriteArrayList<>();
    MacOsLaunchServices firstServices = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.PHASE_ONE && second.get() == null) {
            inPhaseOne.add(Thread.currentThread());
            second.set(launching("second", secondServices, request(secondTimeouts, Optional.empty()), outcomes));
          }
          if (step == MacOsSessionRootStep.PUBLISHED) {
            inPhaseOne.remove(Thread.currentThread());
          }
        })
        .portKeepers((timeouts, outbox) -> {
          if (!inPhaseOne.contains(Thread.currentThread())) {
            return TestPortKeepers.scripted(timeouts, outbox);
          }
          keeperReleases.add(timeouts.portKeeperRelease());
          StuckCarrierPortKeeperKernel kernel = new StuckCarrierPortKeeperKernel(nonce, freed);
          return new MacOsPortKeeper(kernel, new PortKeeperWatch(kernel), timeouts, outbox);
        });
    Thread first = launching("first", firstServices, request(TIMEOUTS.withPortKeeperRelease(Duration.ofMinutes(10)),
        Optional.empty()), outcomes);
    long started = System.nanoTime();
    try {
      while (second.get() == null && System.nanoTime() - started < PROTOCOL_LIMIT.toNanos()) {
        Thread.sleep(10);
      }
      join(second.get());
    } finally {
      freed.countDown();
      join(first);
    }
    System.out.println("RL-4b outcomes " + outcomes + " after " + Duration.ofNanos(System.nanoTime() - started) + ", keeper releases "
        + keeperReleases);

    assertThat(keeperReleases)
        .singleElement()
        .satisfies(release -> assertThat(release)
            .isPositive()
            .isLessThanOrEqualTo(RECLAIM));
    assertThat(outcomes.get("second"))
        .hasMessage(STARTED);
    assertThat(outcomes.get("first"))
        .hasMessage(STARTED);
  }

  @Test
  void reclaimedSessionsTreeIsDeletedOnlyAfterTheRootLockIsReleased() throws Exception {
    Path abandoned = abandoned(Optional.empty());
    Path planted = Files.createDirectory(abandoned.resolve("planted"));
    for (int entry = 0; entry < 2_000; entry++) {
      Files.createFile(planted.resolve("entry-" + entry));
    }
    AtomicReference<String> atTheRelease = new AtomicReference<>();
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    List<String> secondLines = new CopyOnWriteArrayList<>();
    MacOsLaunchServices secondServices = services();
    MacOsLaunchServices firstServices = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.RELEASED && atTheRelease.get() == null) {
            atTheRelease.set("tree " + Files.isDirectory(abandoned, LinkOption.NOFOLLOW_LINKS) + " record " + Files.exists(
                abandoned.resolve(MacOsSessionMetadata.FILE_NAME), LinkOption.NOFOLLOW_LINKS));
            outcomes.put("second", catchThrowable(() -> launcher(secondServices, secondLines::add)
                .launch(request(TIMEOUTS.withSessionRootWait(SHORTEST), Optional.empty()))));
          }
        });

    Throwable first = catchThrowable(() -> launcher(firstServices, _ -> {})
        .launch(request(TIMEOUTS, Optional.empty())));
    System.out.println("RL-4c at the release " + atTheRelease.get() + ", second lines " + secondLines);

    assertThat(first)
        .hasMessage(STARTED);
    assertThat(atTheRelease.get())
        .isEqualTo("tree true record false");
    assertThat(outcomes.get("second"))
        .hasMessage(STARTED);
    assertThat(secondLines)
        .noneMatch(line -> line.contains(abandoned.getFileName()
            .toString()));
    assertThat(abandoned)
        .doesNotExist();
  }

  @Test
  void waitedPhaseOneThatMeetsaRetiredVersionOneRecordLetsaHintedLaunchGoOn() throws Exception {
    CountDownLatch secondWaited = new CountDownLatch(1);
    AtomicReference<Path> retired = new AtomicReference<>();
    Map<String, Throwable> outcomes = new ConcurrentHashMap<>();
    int hint = freePort();
    MacOsLaunchServices secondServices = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.WAITED) {
            secondWaited.countDown();
          }
        });
    AtomicReference<Thread> second = new AtomicReference<>();
    MacOsLaunchServices firstServices = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.PUBLISHED && retired.get() == null) {
            retired.set(retiredVersionOne());
            second.set(launching("second", secondServices, request(TIMEOUTS, Optional.of(hint)), outcomes));
            await(secondWaited);
          }
        });

    Throwable first = catchThrowable(() -> launcher(firstServices, _ -> {})
        .launch(request(TIMEOUTS, Optional.empty())));
    join(second.get());

    assertThat(first)
        .hasMessage(STARTED);
    assertThat(secondWaited.getCount())
        .isZero();
    assertThat(outcomes.get("second"))
        .hasMessage(STARTED);
    assertThat(retired.get()
        .resolve(MacOsSessionMetadata.FILE_NAME))
        .exists();
  }

  @Test
  void everyPhaseOneLineReachesTheSinkAfterOneDeliveryFails() throws Exception {
    Path one = abandoned(Optional.empty());
    Path two = abandoned(Optional.empty());
    RuntimeException refused = new IllegalStateException("the sink refused a line");
    List<String> lines = new CopyOnWriteArrayList<>();
    Consumer<String> sink = line -> {
      if (line.startsWith("Reclaimed abandoned macOS session ")) {
        lines.add(line);
        if (lines.size() == 1) {
          throw refused;
        }
      }
    };

    Throwable thrown = catchThrowable(() -> launcher(services(), sink)
        .launch(request(TIMEOUTS, Optional.empty())));

    assertThat(thrown)
        .isSameAs(refused);
    assertThat(lines)
        .containsExactlyInAnyOrder("Reclaimed abandoned macOS session " + one.getFileName(), "Reclaimed abandoned macOS session "
            + two.getFileName());
    assertThat(one)
        .doesNotExist();
    assertThat(two)
        .doesNotExist();
    assertThat(TestSessionRoots.entries(parent()))
        .containsExactly(TestSessionRoots.ROOT_LOCK);
  }

  @Test
  void reclaimedTreeThatCannotBeDeletedLeavesTheNextOneDeletedAndCarriesTheFailureOfItsLine() throws Exception {
    Path one = abandoned(Optional.empty());
    Path two = abandoned(Optional.empty());
    RuntimeException refused = new IllegalStateException("the sink refused the delete line");
    List<String> reclaimed = new CopyOnWriteArrayList<>();
    List<String> undeleted = new CopyOnWriteArrayList<>();
    AtomicReference<Path> stuck = new AtomicReference<>();
    final Path root = parent();
    Consumer<String> sink = line -> {
      if (line.startsWith(RECLAIMED)) {
        reclaimed.add(line.substring(RECLAIMED.length()));
      }
      if (line.startsWith(UNDELETED)) {
        undeleted.add(line);
        throw refused;
      }
    };
    MacOsLaunchServices services = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.RELEASED && stuck.get() == null) {
            stuck.set(undeletable(root.resolve(reclaimed.getFirst())));
          }
        });

    Throwable thrown;
    try {
      thrown = catchThrowable(() -> launcher(services, sink)
          .launch(request(TIMEOUTS, Optional.empty())));
    } finally {
      if (stuck.get() != null) {
        Files.setPosixFilePermissions(stuck.get(), PosixFilePermissions.fromString("rwx------"));
      }
    }
    System.out.println("UNDELETABLE reclaimed " + reclaimed + " undeleted " + undeleted + " thrown " + thrown);

    assertThat(reclaimed)
        .containsExactlyInAnyOrder(one.getFileName()
            .toString(), two.getFileName()
            .toString());
    Path kept = root.resolve(reclaimed.getFirst());
    Path deleted = root.resolve(reclaimed.getLast());
    assertThat(thrown)
        .isSameAs(refused);
    assertThat(undeleted)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith(UNDELETED + kept.getFileName() + ": "));
    assertThat(deleted)
        .doesNotExist();
    assertThat(kept.resolve("stuck"))
        .isDirectory();
  }

  @ParameterizedTest
  @ValueSource(strings = {"version 1 record left active", "open errno 13, neither GONE nor BUSY", "directory that fails its verify",
      "hasEntries that cannot fork", "record it cannot decode", "root it cannot list"})
  void anUnreadRecordOrRootRefusesaHintedLaunchNamingItWhileAnUnhintedLaunchGoesOn(String unread) throws Exception {
    Path abandoned = abandoned(Optional.empty());
    Path record = abandoned.resolve(MacOsSessionMetadata.FILE_NAME);
    ListingDeniedAcl acl = new ListingDeniedAcl();
    MacOsLaunchServices services = new MacOsLaunchServices((_, _, _) -> {}, acl, StubMacOsLaunchAccess::new,
        Optional.of(temporary.toRealPath()), UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted)
        .registry(hooks.registry())
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, unconfirmed::get));
    switch (unread) {
      case "version 1 record left active" -> TestSessions.asVersion1(abandoned);
      case "open errno 13, neither GONE nor BUSY" -> Files.setPosixFilePermissions(record, Set.of());
      case "directory that fails its verify" -> acl.entries.add(abandoned);
      case "hasEntries that cannot fork" -> acl.unforkable.add(abandoned);
      case "record it cannot decode" -> Files.writeString(record, "not a session record\n");
      case "root it cannot list" -> {
        Path root = parent();
        services = services.rootSteps(step -> {
          if (step == MacOsSessionRootStep.PHASE_ONE) {
            acl.denyListingOf(root);
          }
        });
      }
      default -> throw new IllegalArgumentException(unread);
    }
    int hint = freePort();
    Throwable unhinted;
    Throwable hinted;
    try {
      MacOsLaunchServices launching = services;
      unhinted = catchThrowable(() -> launcher(launching, _ -> {})
          .launch(request(TIMEOUTS, Optional.empty())));
      hinted = catchThrowable(() -> launcher(launching, _ -> {})
          .launch(request(TIMEOUTS, Optional.of(hint))));
    } finally {
      Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-------"));
    }

    String why = unread.equals("root it cannot list") ? "could not list the macOS session root " + parent()
        : "could not read the ports of macOS session " + abandoned.getFileName() + " in " + parent() + ": ";
    assertThat(unhinted)
        .hasMessage(STARTED);
    assertThat(hinted)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("warden refuses this launch with control-plane port " + hint + ", because it " + why)
        .hasMessageEndingWith(", so it cannot tell which ports that session holds");
  }

  @ParameterizedTest
  @ValueSource(strings = {"fe80::1 on lo0, the marker", "127.0.0.1, the backstop", "::1, the backstop",
      "the control-plane port of an unconfirmed record", "the proxy port of an unconfirmed record"})
  void hintOnaPortHeldOnlyWhereAnotherFreePortIsNotRefusesWithThePortTypeAndaFreePortLaunchesRightAfter(String held)
      throws Exception {
    int hint = freePort();
    int other = freePort();
    while (other == hint) {
      other = freePort();
    }
    int recordsOther = other;
    MacOsLaunchServices services = services()
        .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, unconfirmed::get));
    List<ServerSocket> listeners = new ArrayList<>();
    Throwable refused;
    Throwable onaFreePort;
    try {
      switch (held) {
        case "fe80::1 on lo0, the marker" -> listeners.add(listening(linkLocalLoopback(), hint));
        case "127.0.0.1, the backstop" -> listeners.add(listening(LOOPBACK, hint));
        case "::1, the backstop" -> listeners.add(listening(InetAddress.ofLiteral("::1"), hint));
        case "the control-plane port of an unconfirmed record" ->
            abandoned(Optional.of(new MacOsSessionPorts(recordsOther, OptionalInt.of(hint))));
        case "the proxy port of an unconfirmed record" ->
            abandoned(Optional.of(new MacOsSessionPorts(hint, OptionalInt.of(recordsOther))));
        default -> throw new IllegalArgumentException(held);
      }
      int free = freePort();
      while (free == hint || free == recordsOther) {
        free = freePort();
      }
      int unheld = free;
      refused = catchThrowable(() -> launcher(services, _ -> {})
          .launch(request(TIMEOUTS, Optional.of(hint))));
      onaFreePort = catchThrowable(() -> launcher(services, _ -> {})
          .launch(request(TIMEOUTS, Optional.of(unheld))));
    } finally {
      for (ServerSocket listener : listeners) {
        listener.close();
      }
    }

    assertThat(refused)
        .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, portHeld -> assertThat(portHeld.port())
            .isEqualTo(hint));
    assertThat(onaFreePort)
        .hasMessage(STARTED);
  }

  @Test
  void phaseOneThatFailsWhileItHoldsaRecoveredLeaseStillReleasesIt() throws Exception {
    Path abandoned = abandoned(Optional.empty());
    Set<Thread> inPhaseOne = ConcurrentHashMap.newKeySet();
    Error seam = new Error("the payload end seam failed");
    MacOsLaunchServices services = services()
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.PHASE_ONE) {
            inPhaseOne.add(Thread.currentThread());
          }
        })
        .payloadEnds(end -> {
          if (inPhaseOne.contains(Thread.currentThread())) {
            throw seam;
          }
          return end;
        });

    Throwable thrown = catchThrowable(() -> launcher(services, _ -> {})
        .launch(request(TIMEOUTS, Optional.empty())));

    assertThat(thrown)
        .isSameAs(seam);
    assertThat(abandoned.resolve(MacOsSessionMetadata.FILE_NAME))
        .exists();
    assertThat(TestLeases.answer(abandoned))
        .isEqualTo("ACQUIRED");
  }

  @AfterEach
  void endTheSessionsLeftUnconfirmed() throws InterruptedException {
    unconfirmed.set(false);
    assertThat(hooks.runEach())
        .isEmpty();
  }

  private MacOsLaunchServices services() throws IOException {
    return TestLaunchServices.stubbed()
        .registry(hooks.registry())
        .rootedAt(temporary.toRealPath());
  }

  private Path parent() throws IOException {
    return temporary.toRealPath()
        .resolve(LauncherSessionDirectory.NAME);
  }

  private Path abandoned(Optional<MacOsSessionPorts> ports) throws IOException {
    Path directory = TestSessionRoots.newSession(temporary.toRealPath(), new StubDirectoryAcl())
        .path();
    TestSessions.abandoned(directory, TIMEOUTS, Optional.empty(), true, ports);
    return directory;
  }

  private static Path undeletable(Path directory) {
    try {
      Path stuck = Files.createDirectory(directory.resolve("stuck"));
      Files.createFile(stuck.resolve("held"));
      Files.setPosixFilePermissions(stuck, PosixFilePermissions.fromString("r-x------"));
      return stuck;
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private Path retiredVersionOne() {
    try {
      Path directory = abandoned(Optional.empty());
      TestSessions.asVersion1(directory);
      Path record = directory.resolve(MacOsSessionMetadata.FILE_NAME);
      String text = Files.readString(record);
      Files.writeString(record, text.replaceFirst("\nactive\n", "\nretired\n"), StandardOpenOption.WRITE,
          StandardOpenOption.TRUNCATE_EXISTING);
      return directory;
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private void assertHeldByTheRecord(Throwable refused, int port, Path record) {
    assertThat(refused)
        .isInstanceOf(SandboxControlPlanePortHeldException.class)
        .hasMessage("the control-plane port " + port + " is still held by macOS session " + record.getFileName()
            + ", whose end is unconfirmed");
    SandboxControlPlanePortHeldException held = (SandboxControlPlanePortHeldException) refused;
    assertThat(held.port())
        .isEqualTo(port);
    assertThat(held.holderPid())
        .isEmpty();
  }

  private Thread launching(String name, MacOsLaunchServices services, SandboxLaunchRequest request,
      Map<String, Throwable> outcomes, List<Integer> offered) {
    return Thread.ofPlatform()
        .name(name)
        .start(() -> outcomes.put(name, catchThrowable(() -> launcher(services, _ -> {}, (url, _) -> {
          offered.add(URI.create(url)
              .getPort());
          throw new IllegalStateException(STARTED);
        })
            .launch(request))));
  }

  private Thread launching(String name, MacOsLaunchServices services, SandboxLaunchRequest request,
      Map<String, Throwable> outcomes) {
    return Thread.ofPlatform()
        .name(name)
        .start(() -> outcomes.put(name, catchThrowable(() -> launcher(services, _ -> {})
            .launch(request))));
  }

  private static OsSandboxedProcessLauncher launcher(MacOsLaunchServices services, Consumer<String> diagnostics) {
    return launcher(services, diagnostics, (_, _) -> {
      throw new IllegalStateException(STARTED);
    });
  }

  private static OsSandboxedProcessLauncher launcher(MacOsLaunchServices services, Consumer<String> diagnostics,
      StubSeatbeltStart start) {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(start, timeouts -> port -> List.of(), services);
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), diagnostics, SeatbeltServiceGrants.DECIDED, host,
        TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(LOOPBACK, new ProxyBudgetLedger(() -> new HostCeilings(100_000,
            OptionalLong.of(10_000))), List::of));
  }

  private SandboxLaunchRequest request(SandboxTimeouts timeouts, Optional<Integer> controlPlane) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(temporary)
        .logFile(temporary.resolve("launch-" + requests.incrementAndGet() + ".log")
            .toFile())
        .limits(new SandboxLimits(4))
        .timeouts(timeouts);
    controlPlane.ifPresent(port -> builder.controlPlaneHint(URI.create("http://127.0.0.1:" + port + "/")));
    return builder.build();
  }

  private static boolean await(CountDownLatch latch) {
    try {
      return latch.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }

  private static void join(Thread thread) {
    try {
      thread.join(PROTOCOL_LIMIT.toMillis());
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static ServerSocket listening(InetAddress address, int port) throws IOException {
    ServerSocket listener = new ServerSocket();
    listener.bind(new InetSocketAddress(address, port));
    return listener;
  }

  private static InetAddress linkLocalLoopback() throws IOException {
    return Inet6Address.getByAddress(null, InetAddress.ofLiteral("fe80::1")
        .getAddress(), NetworkInterface.getByName(ControlPlaneMarker.LOOPBACK_INTERFACE));
  }

  private static int freePort() throws IOException {
    try (ServerSocket probe = new ServerSocket()) {
      probe.bind(new InetSocketAddress(LOOPBACK, 0));
      return probe.getLocalPort();
    }
  }

  private static final class UnconfirmedAfter implements MacOsPayloadEnd {

    private final CountDownLatch othersWaited;

    private UnconfirmedAfter(CountDownLatch othersWaited) {
      this.othersWaited = othersWaited;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      await(othersWaited);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return confirm(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      await(othersWaited);
      return new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, SandboxEndScanOutcome.notRun(), List.of(),
          Optional.empty());
    }

    @Override
    public boolean ended() {
      return false;
    }
  }

  private static final class RecordingDeadline implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;
    private final List<Long> confirmWithin;

    private RecordingDeadline(MacOsPayloadEnd delegate, List<Long> confirmWithin) {
      this.delegate = delegate;
      this.confirmWithin = confirmWithin;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      delegate.stop(mode, deadlineNanos);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      confirmWithin.add(deadlineNanos - System.nanoTime());
      return delegate.confirm(deadlineNanos);
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }

  private static final class ListingDeniedAcl implements DirectoryAcl {

    private final Set<Path> entries = ConcurrentHashMap.newKeySet();
    private final Set<Path> unforkable = ConcurrentHashMap.newKeySet();
    private final AtomicReference<Path> denied = new AtomicReference<>();

    private ListingDeniedAcl() {
    }

    void denyListingOf(Path root) {
      try {
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("-wx------"));
      } catch (IOException failure) {
        throw new IllegalStateException(failure);
      }
      denied.set(root);
    }

    @Override
    public boolean hasEntries(Path directory) {
      if (unforkable.contains(directory)) {
        throw new IllegalStateException("Cannot run /bin/ls: fork failed with EAGAIN");
      }
      return entries.contains(directory);
    }

    @Override
    public void removeInherited(Path directory) {
      Path root = denied.getAndSet(null);
      if (root != null) {
        try {
          Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        } catch (IOException failure) {
          throw new IllegalStateException(failure);
        }
      }
      entries.remove(directory);
    }
  }
}
