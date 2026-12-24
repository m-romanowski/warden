package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.InstanceOfAssertFactories.STRING;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class BwrapSandboxedProcessLauncherReleaseTest {

  private static final int POLLIN = 0x1;
  private static final Supplier<Process> NO_PROCESS = () -> {
    throw new IllegalStateException("no process expected");
  };

  private Path sessions;

  @BeforeEach
  void openTheStubSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-release-");
  }

  @AfterEach
  void removeTheStubSessionsDirectory() throws IOException {
    try (Stream<Path> tree = Files.walk(sessions)) {
      tree.sorted(Comparator.reverseOrder())
          .forEach(BwrapSandboxedProcessLauncherReleaseTest::delete);
    }
  }

  @Test
  void launchFailingAfterItsSessionOpenedUnloadsAndRemovesTheSessionAndReleasesItsLock(@TempDir Path scratch)
      throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    SandboxEstablishmentException policyFailure = new SandboxEstablishmentException("policy refused");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {
      throw policyFailure;
    }, NO_PROCESS), _ -> {});

    assertThat(thrown)
        .isSameAs(policyFailure);
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchWhosePolicyOutcomeIsUnknownKeepsTheSessionDirectoryAndReleasesItsLockWithoutUnloading(@TempDir Path scratch)
      throws IOException {
    AtomicInteger unloads = new AtomicInteger();

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {
      throw new PrivilegedOutcomeUnknownException("load timed out");
    }, NO_PROCESS), _ -> {});

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class);
    assertThat(unloads)
        .hasValue(0);
    assertThat(thrown.getSuppressed())
        .noneMatch(SandboxEndUnconfirmedException.class::isInstance);
    assertThat(entries())
        .singleElement()
        .satisfies(root -> assertThat(AppArmorSessionProfileNames.isSessionId(root))
            .isTrue());
  }

  @Test
  void failedUnloadKeepsTheSessionDirectoryReleasesItsLockAndLaterSweepUnloadsAndRemovesIt(@TempDir Path scratch)
      throws IOException {
    IllegalStateException unloadFailure = new IllegalStateException("unload refused");
    SandboxEstablishmentException policyFailure = new SandboxEstablishmentException("policy refused");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, () -> {
      throw unloadFailure;
    }, () -> {
      throw policyFailure;
    }, NO_PROCESS), _ -> {});
    List<String> kept = entries();
    AtomicInteger sweptUnloads = new AtomicInteger();
    BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(),
        sweptUnloads::incrementAndGet), _ -> {});

    assertThat(thrown)
        .isSameAs(policyFailure)
        .hasSuppressedException(unloadFailure);
    assertThat(kept)
        .singleElement()
        .satisfies(root -> assertThat(AppArmorSessionProfileNames.isSessionId(root))
            .isTrue());
    assertThat(sweptUnloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchWhoseDiagnosticsFailAfterItsProcessStartedStillDestroysTheProcessStopsTheProxyAndClosesTheSession(
      @TempDir Path scratch
  ) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    AtomicReference<Process> started = new AtomicReference<>();
    List<Path> ports = new ArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");
    IllegalStateException stoppedFailure = new IllegalStateException("diagnostics failed after the stop");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> {
      started.set(sleeping());
      return started.get();
    }), message -> {
      recordSocket(message, ports);
      if (message.startsWith("sandboxed process started")) {
        throw startedFailure;
      }
      if (message.startsWith("proxy stopped")) {
        throw stoppedFailure;
      }
    });

    assertThat(thrown)
        .isSameAs(startedFailure)
        .hasSuppressedException(stoppedFailure);
    assertThat(exitedWithin(started.get()))
        .isTrue();
    assertThat(ports)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchFailingOnItsStartedReportStopsWhatThePayloadForkedBeforeTheSessionGoes(@TempDir Path scratch) throws IOException {
    AtomicReference<Process> started = new AtomicReference<>();
    List<ProcessHandle> forked = new ArrayList<>();
    List<String> aliveAtTheUnload = new ArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, () -> forked.stream()
        .filter(ProcessHandle::isAlive)
        .forEach(child -> aliveAtTheUnload.add(String.valueOf(child.pid()))), () -> {}, () -> {
          started.set(forking());
          return started.get();
        }), message -> {
          if (message.startsWith("sandboxed process started")) {
            forked.addAll(childrenOnceForked(started.get()));
            throw startedFailure;
          }
        });
    forked.forEach(ProcessHandle::destroyForcibly);

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(forked)
        .hasSize(2);
    assertThat(aliveAtTheUnload)
        .isEmpty();
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchFailingOnItsStartedReportAsksThePayloadToStopAsCloseDoes(@TempDir Path scratch) throws IOException {
    Path marker = scratch.toRealPath()
        .resolve("termed");
    AtomicReference<Process> started = new AtomicReference<>();
    List<ProcessHandle> forked = new ArrayList<>();

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      started.set(trapping(marker));
      return started.get();
    }), message -> {
      if (message.startsWith("sandboxed process started")) {
        forked.addAll(childrenOnceForked(started.get(), 1));
        awaitFile(Path.of(marker + ".ready"));
        throw new IllegalStateException("diagnostics failed after the start");
      }
    });
    forked.forEach(ProcessHandle::destroyForcibly);

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class);
    assertThat(forked)
        .hasSize(1);
    assertThat(marker)
        .hasContent("termed");
  }

  @Test
  void launchFailingOnItsStartedReportAfterThePayloadExitedReleasesOnce(@TempDir Path scratch) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    AtomicReference<Process> started = new AtomicReference<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> {
      started.set(exited());
      return started.get();
    }), message -> {
      if (message.startsWith("sandboxed process started")) {
        throw startedFailure;
      }
    });

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchWithControlPlaneWhoseDiagnosticsFailAfterItsProcessStartedStopsTheControlPlaneRelay(@TempDir Path scratch)
      throws IOException {
    Path root = scratch.toRealPath();
    AtomicReference<Process> started = new AtomicReference<>();
    List<Integer> relayPorts = new ArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:9"))
        .build();

    Throwable thrown = launched(request, new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      started.set(sleeping());
      return started.get();
    }), message -> {
      if (message.startsWith("control-plane relay started port=")) {
        relayPorts.add(Integer.parseInt(message.substring("control-plane relay started port=".length())
            .split(" ")[0]));
      }
      if (message.startsWith("sandboxed process started")) {
        throw startedFailure;
      }
    });

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(exitedWithin(started.get()))
        .isTrue();
    assertThat(relayPorts)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void launchWhoseConsumerThrowsCheckedFailureOnTheStartedReportReleasesEverythingAndThrowsItAsItself(@TempDir Path scratch)
      throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    AtomicReference<Process> started = new AtomicReference<>();
    List<Path> ports = new ArrayList<>();
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> {
      started.set(sleeping());
      return started.get();
    }), message -> {
      recordSocket(message, ports);
      if (message.startsWith("sandboxed process started")) {
        checked.throwUndeclared();
      }
    });

    assertThat(thrown)
        .isSameAs(checked);
    assertThat(exitedWithin(started.get()))
        .isTrue();
    assertThat(ports)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void closeWhoseConsumerThrowsCheckedFailureOnTheRelayStopStillRunsEveryStepAndThrowsItAsItself(@TempDir Path scratch)
      throws IOException {
    Path root = scratch.toRealPath();
    AtomicInteger unloads = new AtomicInteger();
    List<Path> ports = new ArrayList<>();
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:9"))
        .build();
    SandboxedProcess process = TestHostTools.trustedLauncher(message -> {
      recordSocket(message, ports);
      if (message.contains("relay stopped")) {
        checked.throwUndeclared();
      }
    }, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> new ForcedStubProcess(Optional.empty())))
        .launch(request);

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(checked);
    assertThat(ports)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void failedLaunchKillsItsProcessThenScansThenUnloads(@TempDir Path scratch) throws IOException {
    List<String> order = new ArrayList<>();
    Process started = new ProcessDouble() {
      @Override
      public OutputStream getOutputStream() {
        return OutputStream.nullOutputStream();
      }

      @Override
      public InputStream getInputStream() {
        return InputStream.nullInputStream();
      }

      @Override
      public InputStream getErrorStream() {
        return InputStream.nullInputStream();
      }

      @Override
      public int waitFor() {
        return 0;
      }

      @Override
      public int exitValue() {
        return 0;
      }

      @Override
      public void destroy() {
        order.add("destroy");
      }

      @Override
      public Process destroyForcibly() {
        order.add("kill");
        return this;
      }

      @Override
      public boolean isAlive() {
        return !order.contains("kill");
      }

      @Override
      public Stream<ProcessHandle> descendants() {
        return Stream.empty();
      }

      @Override
      public long pid() {
        return 1;
      }
    };
    SessionScan scan = _ -> {
      order.add("scan");
      return SandboxEndScanOutcome.empty();
    };

    launched(scratch, new StubBwrapLaunchHost(sessions, () -> order.add("unload"), () -> {}, () -> started, scan), message -> {
      if (message.startsWith("sandboxed process started")) {
        throw new IllegalStateException("stop after the start");
      }
    });

    assertThat(order)
        .containsExactly("kill", "scan", "unload");
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void failedLaunchWhoseSessionCannotBeProvedEmptyKeepsProfileAndDirectoryAndSaysSo(@TempDir Path scratch) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    List<String> reported = new ArrayList<>();
    SandboxEstablishmentException policyFailure = new SandboxEstablishmentException("policy refused");

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {
      throw policyFailure;
    }, NO_PROCESS, _ -> SandboxEndScanOutcome.carrying(List.of(7001L), "a process would not die")), reported::add);

    assertThat(thrown)
        .isSameAs(policyFailure);
    assertThat(unloads)
        .hasValue(0);
    assertThat(entries())
        .singleElement()
        .satisfies(root -> assertThat(AppArmorSessionProfileNames.isSessionId(root))
            .isTrue());
    assertThat(reported)
        .singleElement(STRING)
        .contains("its profile stays loaded and its directory stays, because a process would not die");
    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> {
          assertThat(unconfirmed.reason())
              .isEqualTo(SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT);
          assertThat(unconfirmed.outerPid())
              .isEmpty();
        });
  }

  @Test
  void twoConcurrentClosesAndThenThirdReleaseTheSessionOnce(@TempDir Path scratch) throws Exception {
    AtomicInteger unloads = new AtomicInteger();
    AtomicInteger unloading = new AtomicInteger();
    AtomicInteger mostAtOnce = new AtomicInteger();
    SandboxedProcess process = launchedAndRunning(scratch, message -> {}, () -> {
      unloads.incrementAndGet();
      mostAtOnce.accumulateAndGet(unloading.incrementAndGet(), Math::max);
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      unloading.decrementAndGet();
    });
    Thread first = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    Thread second = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    first.join(Duration.ofSeconds(5));
    second.join(Duration.ofSeconds(5));

    catchThrowable(process::close);

    assertThat(unloads)
        .hasValue(1);
    assertThat(mostAtOnce)
        .hasValue(1);
  }

  @Test
  void closeDuringRunningReleaseWaitsForItsEndAndThrowsNothingOfItWhileTheCloseThatRanItNamesItsFailure(
      @TempDir Path scratch
  ) throws Exception {
    IllegalStateException unloadFailure = new IllegalStateException("unload failed");
    CountDownLatch unloading = new CountDownLatch(1);
    CountDownLatch finish = new CountDownLatch(1);
    SandboxedProcess process = launchedAndRunning(scratch, message -> {}, () -> {
      unloading.countDown();
      awaitAtMost(finish, Duration.ofSeconds(5));
      throw unloadFailure;
    });
    AtomicReference<Throwable> byTheFirst = new AtomicReference<>();
    AtomicReference<Throwable> byTheSecond = new AtomicReference<>();
    final Thread first = Thread.ofPlatform()
        .start(() -> byTheFirst.set(catchThrowable(process::close)));
    unloading.await(5, TimeUnit.SECONDS);
    Thread second = Thread.ofPlatform()
        .start(() -> byTheSecond.set(catchThrowable(process::close)));
    final boolean secondReturnedDuringTheRelease = second.join(Duration.ofMillis(300));

    finish.countDown();
    first.join(Duration.ofSeconds(5));
    second.join(Duration.ofSeconds(5));

    assertThat(secondReturnedDuringTheRelease)
        .isFalse();
    assertThat(byTheFirst.get())
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.SESSION_FILES));
    assertThat(byTheFirst.get()
        .getSuppressed())
        .containsExactly(unloadFailure);
    assertThat(byTheSecond.get())
        .isNull();
  }

  @Test
  void closeInterruptedWhileAnotherCloseReleasesReturnsOnlyOnceThatReleaseEndedAndKeepsTheStatus(@TempDir Path scratch)
      throws Exception {
    CountDownLatch unloading = new CountDownLatch(1);
    CountDownLatch finish = new CountDownLatch(1);
    AtomicBoolean unloadEnded = new AtomicBoolean();
    SandboxedProcess process = launchedAndRunning(scratch, message -> {}, () -> {
      unloading.countDown();
      awaitAtMost(finish, Duration.ofSeconds(5));
      unloadEnded.set(true);
    });
    final Thread first = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    assertThat(unloading.await(5, TimeUnit.SECONDS))
        .isTrue();
    AtomicBoolean endedWhenTheSecondReturned = new AtomicBoolean();
    AtomicBoolean kept = new AtomicBoolean();
    Thread second = Thread.ofPlatform()
        .start(() -> {
          catchThrowable(process::close);
          endedWhenTheSecondReturned.set(unloadEnded.get());
          kept.set(Thread.currentThread()
              .isInterrupted());
        });
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (second.getState() != Thread.State.WAITING && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(1);
    }
    second.interrupt();
    final boolean returnedDuringTheRelease = second.join(Duration.ofMillis(200));

    finish.countDown();
    first.join(Duration.ofSeconds(5));
    second.join(Duration.ofSeconds(5));

    assertThat(returnedDuringTheRelease)
        .isFalse();
    assertThat(endedWhenTheSecondReturned)
        .isTrue();
    assertThat(kept)
        .isTrue();
  }

  @Test
  void closeAndForcedDestroyFromTheDiagnosticsConsumerAfterTheVerdictReturnAndRunNothingAgain(@TempDir Path scratch)
      throws Exception {
    AtomicInteger unloads = new AtomicInteger();
    AtomicInteger proxyStops = new AtomicInteger();
    AtomicReference<SandboxedProcess> self = new AtomicReference<>();
    ScriptedProcess direct = new ScriptedProcess(false, Stream::empty);
    SandboxedProcess process = launchedAndRunning(scratch, direct, message -> {
      if (message.startsWith("proxy stopped") && proxyStops.incrementAndGet() < 20) {
        catchThrowable(self.get()::close);
        catchThrowable(self.get()::destroyForcibly);
      }
    }, unloads::incrementAndGet);
    self.set(process);

    boolean returned = Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(process::close))
        .join(Duration.ofSeconds(5));

    assertThat(returned)
        .isTrue();
    assertThat(proxyStops)
        .hasValue(1);
    assertThat(unloads)
        .hasValue(1);
  }

  @Test
  void forcedDestroyOnAnotherThreadDuringTheReleaseKillsWithoutWaitingForIt(@TempDir Path scratch) throws Exception {
    CountDownLatch unloading = new CountDownLatch(1);
    CountDownLatch finish = new CountDownLatch(1);
    ScriptedProcess direct = new ScriptedProcess(false, Stream::empty);
    SandboxedProcess process = launchedAndRunning(scratch, direct, message -> {}, () -> {
      unloading.countDown();
      awaitAtMost(finish, Duration.ofSeconds(5));
    });
    Thread closing = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    assertThat(unloading.await(5, TimeUnit.SECONDS))
        .isTrue();

    boolean returnedDuringTheRelease = Thread.ofPlatform()
        .start(() -> catchThrowable(process::destroyForcibly))
        .join(Duration.ofSeconds(1));
    finish.countDown();
    closing.join(Duration.ofSeconds(5));

    assertThat(returnedDuringTheRelease)
        .isTrue();
    assertThat(direct.killed)
        .hasValue(1);
  }

  @Test
  void forcedDestroyFromTheDiagnosticsConsumerAfterTheVerdictStillKillsTheTree(@TempDir Path scratch) throws Exception {
    AtomicInteger killedBeforeTheProxyStopped = new AtomicInteger(-1);
    AtomicReference<SandboxedProcess> self = new AtomicReference<>();
    ScriptedProcess direct = new ScriptedProcess(false, Stream::empty);
    SandboxedProcess process = launchedAndRunning(scratch, direct, message -> {
      if (message.startsWith("proxy stopped")) {
        killedBeforeTheProxyStopped.set(direct.killed.get());
        self.get()
            .destroyForcibly();
      }
    }, () -> {});
    self.set(process);

    catchThrowable(process::close);

    assertThat(killedBeforeTheProxyStopped)
        .hasValue(0);
    assertThat(direct.killed)
        .hasValue(1);
  }

  private SandboxedProcess launchedAndRunning(Path scratch, Consumer<String> diagnostics, Runnable unload) throws IOException {
    return launchedAndRunning(scratch, new ForcedStubProcess(Optional.empty()), diagnostics, unload);
  }

  private SandboxedProcess launchedAndRunning(Path scratch, Process direct, Consumer<String> diagnostics, Runnable unload)
      throws IOException {
    Path root = scratch.toRealPath();
    return TestHostTools.trustedLauncher(diagnostics,
        new StubBwrapLaunchHost(sessions, unload, () -> {}, () -> direct))
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", "true")
            .sandboxRoot(root)
            .logFile(root.resolve("launch.log")
                .toFile())
            .build());
  }

  private static void awaitAtMost(CountDownLatch latch, Duration limit) {
    try {
      latch.await(limit.toNanos(), TimeUnit.NANOSECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static Throwable launched(Path scratch, BwrapLaunchHost host, Consumer<String> diagnostics) throws IOException {
    Path root = scratch.toRealPath();
    return launched(SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .build(), host, diagnostics);
  }

  private static Throwable launched(SandboxLaunchRequest request, BwrapLaunchHost host, Consumer<String> diagnostics) {
    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(diagnostics, host);
    return catchThrowable(() -> launcher.launch(request));
  }

  private List<String> entries() throws IOException {
    try (Stream<Path> listed = Files.list(sessions)) {
      return listed.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  private static Process sleeping() {
    try {
      return TestProcesses.start(List.of("/bin/sleep", "30"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  private static Process forking() {
    try {
      return TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 30 & /bin/sleep 30 & wait"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  private static void awaitFile(Path file) {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (!Files.exists(file) && System.nanoTime() - deadline < 0) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10));
    }
  }

  private static Process trapping(Path marker) {
    try {
      String trap = "trap \"echo termed > " + marker + "; exit\" TERM";
      String child = trap + "; : > " + marker + ".ready; while :; do /bin/sleep 1 & wait $!; done";
      return TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sh -c '" + child + "' & wait"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  private static Process exited() {
    try {
      Process process = TestProcesses.start(List.of("/bin/sh", "-c", "true"));
      process.waitFor();
      return process;
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  private static List<ProcessHandle> childrenOnceForked(Process process) {
    return childrenOnceForked(process, 2);
  }

  private static List<ProcessHandle> childrenOnceForked(Process process, int expected) {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    List<ProcessHandle> children = process.children()
        .toList();
    while (children.size() < expected && System.nanoTime() - deadline < 0) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10));
      children = process.children()
          .toList();
    }
    return children;
  }

  private static boolean exitedWithin(Process process) {
    try {
      return process.waitFor(10, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }

  private static boolean listening(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }

  private static void delete(Path entry) {
    try {
      Files.deleteIfExists(entry);
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  @Test
  void sessionOfTheStartAbandonedAtItsBoundIsReleasedOnlyOnceThatStartHasEnded(@TempDir Path scratch) throws Exception {
    SessionProcessStarter starter = new SessionProcessStarter(Duration.ofMillis(300), serve -> SandboxThreads.namedDaemonThread(
        "starter-under-test", serve));
    CountDownLatch startMayEnd = new CountDownLatch(1);
    List<String> events = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> events.add("unload"), () -> {}, () -> starter.start(() -> {
      awaitQuietly(startMayEnd);
      events.add("start ended");
      return new ForcedStubProcess(Optional.empty());
    }));

    final Throwable thrown = launched(scratch, host, message -> {});
    SandboxedPayloadRows.pause(Duration.ofMillis(300));
    final List<String> beforeTheEnd = List.copyOf(events);
    final List<String> entriesBeforeTheEnd = entries();
    startMayEnd.countDown();
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    List<String> left = entries();
    while (!left.isEmpty() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
      left = entries();
    }

    assertThat(thrown)
        .isInstanceOf(SessionStartAbandonedException.class);
    assertThat(beforeTheEnd)
        .isEmpty();
    assertThat(entriesBeforeTheEnd)
        .isNotEmpty();
    assertThat(events)
        .containsExactly("start ended", "unload");
    assertThat(left)
        .isEmpty();
  }

  @Test
  void launchWhoseInitCannotBeCapturedFailsAndLeavesNothing(@TempDir Path scratch) throws Exception {
    AtomicInteger unloads = new AtomicInteger();
    Process started = sleeping();
    SandboxEstablishmentException refusal = new SandboxEstablishmentException("bwrap started no pid-namespace init within 5000 ms");
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, unloads::incrementAndGet, () -> started, _ -> {
      throw refusal;
    });

    Throwable thrown = launched(scratch, host, message -> {});

    assertThat(thrown)
        .isSameAs(refusal);
    assertThat(started.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void failingReleaseOfAnAbandonedStartReachesTheDiagnostics(@TempDir Path scratch) throws Exception {
    SessionProcessStarter starter = new SessionProcessStarter(Duration.ofMillis(300), serve -> SandboxThreads.namedDaemonThread(
        "starter-under-test", serve));
    CountDownLatch startMayEnd = new CountDownLatch(1);
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {
      throw new IllegalStateException("the unload was refused");
    }, () -> {}, () -> starter.start(() -> {
      awaitQuietly(startMayEnd);
      return new ForcedStubProcess(Optional.empty());
    }));

    final Throwable thrown = launched(scratch, host, diagnostics::add);
    startMayEnd.countDown();
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (diagnostics.stream()
        .noneMatch(line -> line.contains("was not released once that start ended")) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }

    assertThat(thrown)
        .isInstanceOf(SessionStartAbandonedException.class);
    assertThat(diagnostics)
        .anyMatch(line -> line.contains("was not released once that start ended") && line.contains("the unload was refused"));
  }

  @Test
  void bothPlumbingExecutablesAreBoundReadOnlyIntoTheBridgeDirectoryAfterEveryMountOfTheCaller(@TempDir Path scratch)
      throws Exception {
    Path root = scratch.toRealPath();
    Path socat = Files.createFile(root.resolve("socat"));
    Path sleep = Files.createFile(root.resolve("sleep"));
    Path mounted = Files.createDirectories(root.resolve("mounted"));
    Path sandboxRoot = Files.createDirectories(root.resolve("root"));
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      throw new IllegalStateException("stop at the start");
    });
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(sandboxRoot)
        .logFile(root.resolve("launch.log")
            .toFile())
        .pathMount(PathMount.readWrite(mounted))
        .build();
    Path shell = Path.of("/bin/sh");
    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(LinuxHostTools.builder()
        .sudo(TestHostTools.SUDO)
        .bwrap(shell)
        .socat(socat)
        .sleep(sleep)
        .shell(shell)
        .build(), _ -> {}, host);

    catchThrowable(() -> launcher.launch(request));
    List<String> arguments = host.arguments();

    int caller = indexOf(arguments, List.of("--bind", mounted.toString(), mounted.toString()));
    assertThat(caller)
        .isPositive();
    for (Path executable : List.of(socat, sleep)) {
      String inTheBridge = AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/" + executable.getFileName();
      int bridge = arguments.indexOf(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY);
      assertThat(indexOf(arguments, List.of("--ro-bind", executable.toString(), inTheBridge)))
          .isGreaterThan(caller);
      assertThat(arguments)
          .doesNotContainSequence("--ro-bind", executable.toString(), executable.toString())
          .doesNotContainSequence("--bind", executable.toString(), inTheBridge);
      assertThat(bridge)
          .isLessThan(indexOf(arguments, List.of("--ro-bind", executable.toString(), inTheBridge)));
    }
  }

  @Test
  void directoriesAboveAnExceptionArePreparedBeforeTheRootsBindAndMissingOnesInTheRootReported(@TempDir Path scratch) throws Exception {
    Path root = scratch.toRealPath();
    Path sandboxRoot = Files.createDirectories(root.resolve("root"));
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      throw new IllegalStateException("stop at the start");
    });
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(sandboxRoot)
        .logFile(root.resolve("launch.log")
            .toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(root), "everything"))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(root.resolve("private/.env")), "private", AccessKind.READ))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(sandboxRoot.resolve("missing/.env")), "missing", AccessKind.READ))
        .build();

    catchThrowable(() -> TestHostTools.trustedLauncher(TestHostTools.shellForEveryTool(), diagnostics::add, host)
        .launch(request));

    assertThat(host.arguments())
        .containsSubsequence("--dir", root.resolve("private")
            .toString(), "--bind", sandboxRoot.toString())
        .doesNotContain(sandboxRoot.resolve("missing")
            .toString());
    assertThat(diagnostics)
        .filteredOn(line -> line.contains("missing ancestor directory"))
        .singleElement()
        .asString()
        .contains(sandboxRoot.resolve("missing")
            .toString());
  }

  @ParameterizedTest
  @CsvSource({
      "PLAIN,elsewhere,elsewhere,,tool",
      "PLAIN,root,root,,tool",
      "PLAIN,tool,root,,",
      "PLAIN,aboveTheTool,root,,",
      "PLAIN,linkToTheTool,root,,",
      "PLAIN,root,tool,,tool",
      "PLAIN,root,aboveTheTool,,tool",
      "PLAIN,belowTheRoot,tool,,tool",
      "PLAIN,root,tool,linkToTheRoot,",
      "PLAIN,root,tool,root,tool",
      "PLAIN,elsewhere,tool,,",
      "PLAIN,elsewhere,aboveTheTool,,",
      "PLAIN,elsewhere,linkToTheTool,,",
      "PLAIN,elsewhere,linkInTheRootToTheTool,,",
      "PLAIN,root,root,tool,",
      "PLAIN,aboveTheRoot,tool,,tool",
      "PLAIN,elsewhere,aboveTheRoot,,tool",
      "PLAIN,top,tool,,tool",
      "PLAIN,elsewhere,loopInTheRoot,,tool",
      "PLAIN,tool,loopInTheRoot,,",
      "PLAIN,elsewhere,noPath,,tool",
      "PLAIN,root,root,noPath,tool",
      "LINKED,elsewhere,elsewhere,,tool+cfg",
      "LINKED,root,elsewhere,,tool",
      "LINKED,resolvedRoot,elsewhere,,tool",
      "LINKED,elsewhere,root,,tool+cfg",
      "LINKED,elsewhere,resolvedRoot,,tool",
      "LINKED,elsewhere,linkInTheRootToTheResolvedRoot,,tool",
      "LINKED,root,tool,,",
      "LINKED_AND_MOUNTED_BELOW,root,tool,,tool+cfg"
  })
  void startDirectoryAndHomeThatNothingBindsAreLeftMissingWithWhatLiesBelowThem(
      String layout,
      String directory,
      String home,
      String pwd,
      String prepared,
      @TempDir Path scratch
  ) throws Exception {
    Path base = scratch.toRealPath();
    Path resolved = Files.createDirectories(base.resolve("data/ws/cfg"))
        .getParent();
    Path tool = Files.createDirectories(base.resolve("home/tool"));
    Path root = layout.equals("PLAIN") ? resolved : Files.createSymbolicLink(base.resolve("ws"), resolved);
    String noPath = "/no\0path";
    Map<String, Path> places = new HashMap<>(Map.of("root", root, "resolvedRoot", resolved, "aboveTheRoot", resolved.getParent(),
        "tool", tool, "aboveTheTool", tool.getParent(), "elsewhere", Files.createDirectory(base.resolve("elsewhere")), "top",
        Path.of("/"), "linkToTheTool", Files.createSymbolicLink(base.resolve("to-tool"), tool)));
    places.put("linkInTheRootToTheTool", Files.createSymbolicLink(root.resolve("to-tool"), tool));
    places.put("linkInTheRootToTheResolvedRoot", Files.createSymbolicLink(root.resolve("to-root"), resolved));
    places.put("linkToTheRoot", Files.createSymbolicLink(base.resolve("to-the-root"), root));
    places.put("belowTheRoot", resolved.resolve("cfg"));
    places.put("loopInTheRoot", Files.createSymbolicLink(root.resolve("loop"), Path.of("loop")));
    Map<String, String> environment = new HashMap<>(Map.of("HOME", home.equals("noPath") ? noPath : places.get(home)
        .toString()));
    if (pwd != null) {
      environment.put("PWD", pwd.equals("noPath") ? noPath : places.get(pwd)
          .toString());
    }
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .workingDirectory(places.get(directory)
            .toFile())
        .environment(environment)
        .logFile(base.resolve("launch.log")
            .toFile())
        .filesystemRule(FilesystemRule.exception(RulePath.literal(tool.resolve(".env")), "fixture", AccessKind.READ))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(root.resolve("cfg/.env")), "fixture", AccessKind.READ));
    if (layout.equals("LINKED_AND_MOUNTED_BELOW")) {
      request.pathMount(PathMount.readWrite(Files.createDirectory(resolved.resolve("mounted"))));
    }
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      throw new IllegalStateException("stop at the start");
    });

    catchThrowable(() -> TestHostTools.trustedLauncher(TestHostTools.shellForEveryTool(), diagnostics::add, host)
        .launch(request.build()));

    List<String> expected = prepared == null ? List.of() : List.of(prepared.split("\\+"));
    Map<String, Path> watched = layout.equals("PLAIN") ? Map.of("tool", tool) : Map.of("tool", tool, "cfg", resolved.resolve("cfg"));
    watched.forEach((name, place) -> {
      assertThat(Collections.indexOfSubList(host.arguments(), List.of("--dir", place.toString())) >= 0)
          .isEqualTo(expected.contains(name));
    });
    assertThat(diagnostics)
        .filteredOn(line -> line.startsWith("Nothing can be created at or below "))
        .hasSize(expected.contains("tool") ? 0 : 1)
        .allMatch(line -> line.contains("reach no file: " + tool.resolve(".env") + ". It is"));
    assertThat(host.arguments())
        .contains("--bind")
        .doesNotContain("--chdir");
  }

  private static int indexOf(List<String> arguments, List<String> wanted) {
    return Collections.indexOfSubList(arguments, wanted);
  }

  @Test
  void launchOfCapturedLiveInitDropsTheLaunchersReaderOnceCapturedAndLetsItsGateGoAfterTheStartedReportWritingNothingToItsInput(
      @TempDir Path scratch
  ) throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    SessionEnd live = NoNamespace.endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(), () -> PollOutcome.CLEAN, () -> KillAnswer.SENT));
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> RecordedInputProcess.running(events),
            _ -> {
              events.add("captured");
              return live;
            })
        .gatedBy(_ -> RecordedGate.into(events));
    Path root = scratch.toRealPath();

    Throwable thrown = launched(root, host, line -> {
      if (line.startsWith("sandboxed process started")) {
        events.add("reported");
      }
    });

    assertThat(thrown)
        .isNull();
    assertThat(events)
        .containsExactly("captured", RecordedGate.DROPPED, "reported", RecordedGate.LET_GO);
    assertThat(host.calls())
        .containsSubsequence("policy", "gate", "start", "capture");
  }

  @Test
  void launchWhoseOuterHeldItsGateAndEndedBeforeTheByteIsRefusedNamingItsExitAndKillsItsInitThroughItsPidfdFirst(@TempDir Path scratch)
      throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    Process[] ended = new Process[1];
    SessionEnd end = NoNamespace.endOf(new FakeInitPidfd(events, () -> PollOutcome.READABLE, () -> KillAnswer.SENT));
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> null, _ -> end)
        .gatedBy(FifoLaunchGate::createIn)
        .startingWith(argv -> {
          ended[0] = readingTheGateOf(argv, "exit 0");
          awaitEnd(ended[0]);
          return ended[0];
        });

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("writing the byte that lets the payload go to the gate of bwrap pid " + ended[0].pid() + " failed with EPIPE (32),"
            + " and bwrap pid " + ended[0].pid() + " ended with exit 0, so warden let no payload go");
    assertThat(events)
        .first()
        .isEqualTo("KILL init");
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchWhoseLiveOuterClosedItsGateIsRefusedAndKillsItsInitThroughItsPidfdBeforeTheTermRound(@TempDir Path scratch)
      throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    long[] captured = new long[1];
    List<Duration> kills = new CopyOnWriteArrayList<>();
    Path ready = scratch.resolve("gate-closed");
    Process[] closing = new Process[1];
    SessionEnd end = NoNamespace.endOf(new FakeInitPidfd(events, () -> PollOutcome.READABLE, () -> {
      events.add(closing[0].isAlive() ? "the outer runs" : "the outer ended");
      kills.add(Duration.ofNanos(System.nanoTime() - captured[0]));
      return KillAnswer.SENT;
    }));
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> null, _ -> {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (!Files.exists(ready) && System.nanoTime() - deadline < 0) {
        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
      }
      captured[0] = System.nanoTime();
      return end;
    })
        .gatedBy(FifoLaunchGate::createIn)
        .startingWith(argv -> {
          closing[0] = readingTheGateOf(argv, "exec 4<&-; : > '" + ready + "'; exec /bin/sleep 30");
          return closing[0];
        });

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("writing the byte that lets the payload go to the gate of bwrap pid " + closing[0].pid()
            + " failed with EPIPE (32)")
        .hasMessageEndingWith(", so warden let no payload go");
    assertThat(events)
        .startsWith("KILL init", "the outer runs");
    assertThat(kills.getFirst())
        .isLessThan(SandboxTimeouts.DEFAULT_GRACEFUL_SHUTDOWN.dividedBy(5));
    assertThat(closing[0].isAlive())
        .isFalse();
  }

  @Test
  void launchWhoseOuterStillHoldsItsGateGetsTheByteThroughItAndNothingThroughItsInput(@TempDir Path scratch) throws Exception {
    Path read = scratch.resolve("read");
    Path ready = scratch.resolve("gate-open");
    Process[] holding = new Process[1];
    SessionEnd live = NoNamespace.endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(), () -> PollOutcome.CLEAN, () -> KillAnswer.SENT));
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> null, _ -> {
      awaitFile(ready);
      return live;
    })
        .gatedBy(FifoLaunchGate::createIn)
        .startingWith(argv -> {
          holding[0] = readingTheGateOf(argv, ": > '" + ready + "'; gate=$(/usr/bin/od -An -tx1 <&4 | /usr/bin/tr -d ' \\n');"
              + " input=$(/usr/bin/wc -c | /usr/bin/tr -d ' '); echo \"$gate $input\" > '" + read + "'");
          return holding[0];
        });

    Throwable thrown = launched(scratch, host, _ -> {});
    final boolean gateNamed = Files.exists(Path.of(host.arguments()
        .getFirst())
        .resolveSibling(FifoLaunchGate.FILE_NAME), LinkOption.NOFOLLOW_LINKS);
    holding[0].getOutputStream()
        .close();
    boolean ended = holding[0].waitFor(5, TimeUnit.SECONDS);

    assertThat(thrown)
        .isNull();
    assertThat(gateNamed)
        .isFalse();
    assertThat(ended)
        .isTrue();
    assertThat(read)
        .hasContent("01 0");
  }

  @Test
  void launchWhoseOuterEndsWithinTheWaitAfterItsByteFailedIsRefusedNamingThatExit(@TempDir Path scratch) throws Exception {
    Process ending = new EndingInTheTimedWaitProcess(4244);
    SessionEnd end = NoNamespace.endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(), () -> PollOutcome.READABLE,
        () -> KillAnswer.SENT));
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> ending, _ -> end)
        .gatedBy(_ -> RecordedGate.refusingInto(new CopyOnWriteArrayList<>()));

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("writing the byte that lets the payload go to the gate of bwrap pid 4244 failed with EPIPE (32), and bwrap pid 4244"
            + " ended with exit 0, so warden let no payload go");
  }

  @Test
  void launchRefusedAtItsCaptureClosesItsGateWithoutTheByteAndWritesNothingToItsInput(@TempDir Path scratch) throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> RecordedInputProcess.ended(events),
            _ -> {
              throw new SandboxEstablishmentException("the seam refused the capture");
            })
        .gatedBy(_ -> RecordedGate.into(events));

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the seam refused the capture");
    assertThat(events)
        .containsExactly(RecordedGate.CLOSED);
  }

  @Test
  void launchWhoseStartedReportFailsClosesItsGateWithoutTheByteAndWritesNothingToItsInput(@TempDir Path scratch) throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> RecordedInputProcess.running(events),
            _ -> NoNamespace.end())
        .gatedBy(_ -> RecordedGate.into(events));
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");

    Throwable thrown = launched(scratch, host, line -> {
      if (line.startsWith("sandboxed process started")) {
        throw startedFailure;
      }
    });

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(events)
        .containsExactly(RecordedGate.DROPPED, RecordedGate.CLOSED);
  }

  @Test
  void launchWhoseInitCannotBeCapturedClosesItsGateWithoutTheByteAndWritesNothingToItsInput(@TempDir Path scratch) throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    SandboxEstablishmentException refusal = new SandboxEstablishmentException("bwrap started no pid-namespace init within 5000 ms");
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> RecordedInputProcess.running(events), _ -> {
      throw refusal;
    })
        .gatedBy(_ -> RecordedGate.into(events));

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .isSameAs(refusal);
    assertThat(events)
        .containsExactly(RecordedGate.CLOSED);
  }

  @Test
  void launchWhoseStartFailsClosesItsGateWithoutTheByte(@TempDir Path scratch) throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      throw new SandboxEstablishmentException("the seam refused the start");
    })
        .gatedBy(_ -> RecordedGate.into(events));

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .hasMessage("the seam refused the start");
    assertThat(events)
        .containsExactly(RecordedGate.CLOSED);
  }

  @Test
  void launchRefusedBeforeItsStartMakesNoGate(@TempDir Path scratch) throws Exception {
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {
      throw new SandboxEstablishmentException("policy refused");
    }, () -> {
      throw new IllegalStateException("no process expected");
    });

    Throwable thrown = launched(scratch, host, _ -> {});

    assertThat(thrown)
        .hasMessage("policy refused");
    assertThat(host.calls())
        .doesNotContain("gate");
  }

  @Test
  void outerIsGivenTheSessionsToolsDirectoryOnlyAsItsProgramAndBindsNothingOfIt(@TempDir Path scratch) throws Exception {
    Path[] tools = new Path[1];
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      throw new IllegalStateException("stop at the start");
    })
        .gatedBy(given -> {
          tools[0] = given;
          return RecordedGate.into(new CopyOnWriteArrayList<>());
        });

    launched(scratch, host, _ -> {});
    List<String> arguments = host.arguments();

    assertThat(tools[0].getFileName())
        .hasToString("tools");
    assertThat(arguments.getFirst())
        .isEqualTo(tools[0].resolve(BwrapSandboxedProcessLauncher.TRAMPOLINE_FILE_NAME)
            .toString());
    assertThat(arguments.subList(1, arguments.size()))
        .noneMatch(argument -> argument.contains(tools[0].toString()))
        .contains(tools[0].resolveSibling("session")
            .toString());
  }

  private static void awaitEnd(Process process) {
    try {
      process.waitFor(5, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static Process readingTheGateOf(List<String> argv, String then) {
    Path gate = Path.of(argv.getFirst())
        .resolveSibling(FifoLaunchGate.FILE_NAME);
    try {
      return TestProcesses.start(List.of("/bin/sh", "-c", "exec 4< \"$0\"; " + then, gate.toString()));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  @Test
  void failedLaunchWhoseScanIsEmptyWhileItsOuterHasNotEndedKeepsTheSessionForLaterOpen(@TempDir Path scratch) throws Exception {
    AtomicInteger unloads = new AtomicInteger();
    List<String> reported = new CopyOnWriteArrayList<>();
    Process unkillable = RecordedInputProcess.unkillable(new CopyOnWriteArrayList<>());
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, unloads::incrementAndGet, () -> unkillable, _ -> {
      throw new SandboxEstablishmentException("no read of the outer");
    });

    Throwable thrown = launched(scratch, host, reported::add);

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(unloads)
        .hasValue(0);
    assertThat(entries())
        .singleElement()
        .satisfies(root -> assertThat(AppArmorSessionProfileNames.isSessionId(root))
            .isTrue());
    assertThat(reported)
        .anyMatch(line -> line.contains("its profile stays loaded and its directory stays"));
  }

  @Test
  void abandonedStartWhoseDestroyWasRefusedKeepsTheSessionForLaterOpen(@TempDir Path scratch) throws Exception {
    SessionProcessStarter starter = new SessionProcessStarter(Duration.ofMillis(300), serve -> SandboxThreads.namedDaemonThread(
        "starter-under-test", serve));
    CountDownLatch startMayEnd = new CountDownLatch(1);
    AtomicInteger unloads = new AtomicInteger();
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> starter.start(() -> {
      awaitQuietly(startMayEnd);
      return RecordedInputProcess.unkillable(new CopyOnWriteArrayList<>());
    }));

    final Throwable thrown = launched(scratch, host, _ -> {});
    startMayEnd.countDown();
    SandboxedPayloadRows.pause(Duration.ofSeconds(4));

    assertThat(thrown)
        .isInstanceOf(SessionStartAbandonedException.class);
    assertThat(unloads)
        .hasValue(0);
    assertThat(entries())
        .hasSize(1);
  }

  @Test
  void abandonedEmbeddedStartClosesEveryBackendExitItOpensAndNeverCallsTheBackendsProcess(@TempDir Path scratch) throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    RecordingPidfdBinding pidfds = new RecordingPidfdBinding()
        .polling(POLLIN);
    try {
      Throwable thrown = abandonedEmbeddedStart(scratch, backend, pidfds);
      List<String> left = entriesOnceReleased(() -> pidfds.callsOf("close") > 0);

      assertThat(thrown)
          .isInstanceOf(SessionStartAbandonedException.class);
      assertThat(left)
          .isEmpty();
      assertThat(pidfds.callsOf("pidfd_open"))
          .isOne();
      assertThat(pidfds.callsOf("close"))
          .isEqualTo(pidfds.callsOf("pidfd_open"));
      assertThat(backend.calls())
          .isEmpty();
    } finally {
      started.destroyForcibly();
    }
  }

  @Test
  void abandonedEmbeddedStartWhoseBackendIsGoneReleasesTheSession(@TempDir Path scratch) throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    RecordingPidfdBinding pidfds = new RecordingPidfdBinding()
        .opening(-Errno.ESRCH);
    try {
      Throwable thrown = abandonedEmbeddedStart(scratch, backend, pidfds);
      List<String> left = entriesOnceReleased(() -> true);

      assertThat(thrown)
          .isInstanceOf(SessionStartAbandonedException.class);
      assertThat(left)
          .isEmpty();
      assertThat(backend.calls())
          .isEmpty();
    } finally {
      started.destroyForcibly();
    }
  }

  @Test
  void abandonedEmbeddedStartWhoseExitReadThrowsAnErrorIsKilledAndReleasesTheSession(@TempDir Path scratch) throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    try {
      Throwable thrown = abandonedEmbeddedStart(scratch, backend, new RecordingPidfdBinding(), _ -> {
        throw new LinkageError("the exit read could not be linked");
      });
      List<String> left = entriesOnceReleased(() -> true);

      assertThat(thrown)
          .isInstanceOf(SessionStartAbandonedException.class);
      assertThat(started.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      assertThat(left)
          .isEmpty();
      assertThat(backend.calls())
          .isEmpty();
    } finally {
      started.destroyForcibly();
    }
  }

  @Test
  void abandonedStartWhoseOuterIsReadThroughItsHandleAndReadsAliveKeepsTheSessionSayingItsEndIsUnconfirmed(@TempDir Path scratch)
      throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    List<String> reported = new CopyOnWriteArrayList<>();
    try {
      Throwable thrown = abandonedEmbeddedStart(scratch, backend, new RecordingPidfdBinding(),
          outer -> new HandleBackendExit(outer.pid(), Optional.of(new UnstoppableProcess(outer.pid(), "bwrap"))), reported::add);
      List<String> kept = keptReportsOnceMade(reported);
      List<String> left = entries();

      assertThat(thrown)
          .isInstanceOf(SessionStartAbandonedException.class);
      assertThat(left)
          .hasSize(1);
      assertThat(kept)
          .containsExactly("kept sandbox session " + left.getFirst() + ": its profile stays loaded and its directory stays,"
              + " because pid " + started.pid() + ", which warden started for it, could not be confirmed ended. A later open"
              + " retries it.");
      assertThat(backend.calls())
          .isEmpty();
    } finally {
      started.destroyForcibly();
    }
  }

  @Test
  void exitAfterTheStartReadsTheRetainedHandleWhenOpeningThePidfdThrowsAnError() throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    try {
      BackendExit exit = BwrapSandboxedProcessLauncher.exitAfterTheStart(new TerminalBackendProcess(backend), () -> {
        throw new LinkageError("the pidfd binding could not be linked");
      });
      backend.recordFromNowOn();
      boolean endedBeforeTheKill = exit.ended();
      exit.signal(BackendSignal.KILL);

      assertThat(endedBeforeTheKill)
          .isFalse();
      assertThat(started.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      assertThat(backend.calls())
          .isEmpty();
    } finally {
      started.destroyForcibly();
    }
  }

  @Test
  void failedLaunchNeverCallsTheBackendsProcess(@TempDir Path scratch) throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    RecordingPidfdBinding pidfds = new RecordingPidfdBinding()
        .polling(0, POLLIN);
    SandboxEstablishmentException refusal = new SandboxEstablishmentException("bwrap started no pid-namespace init within 5000 ms");
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, () -> {
      TerminalBackendProcess outer = new TerminalBackendProcess(backend);
      backend.blockFromNowOn();
      return outer;
    }, _ -> {
      throw refusal;
    })
        .openingBackendPidfdsThrough(pidfds);
    try {
      Throwable thrown = launchedWithin(scratch, host);

      assertThat(thrown)
          .isSameAs(refusal);
      assertThat(backend.calls())
          .isEmpty();
      assertThat(pidfds.callsOf("pidfd_send_signal"))
          .isOne();
      assertThat(pidfds.callsOf("close"))
          .isEqualTo(pidfds.callsOf("pidfd_open"));
      assertThat(entries())
          .isEmpty();
    } finally {
      backend.unblock();
      started.destroyForcibly();
    }
  }

  @Test
  void failedLaunchWhoseBackendPidfdCannotBeOpenedNeverCallsTheBackendsProcess(@TempDir Path scratch) throws Exception {
    Process started = sleeping();
    ConsumersBackend backend = new ConsumersBackend(started);
    RecordingPidfdBinding pidfds = new RecordingPidfdBinding()
        .opening(-Errno.EMFILE, -Errno.EMFILE);
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> {
      TerminalBackendProcess outer = new TerminalBackendProcess(backend);
      backend.blockFromNowOn();
      return outer;
    })
        .openingBackendPidfdsThrough(pidfds);
    try {
      Throwable thrown = launchedWithin(scratch, host);

      assertThat(thrown)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("could not open a pidfd on the embedded backend pid " + started.pid());
      assertThat(backend.calls())
          .isEmpty();
      assertThat(started.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      assertThat(entries())
          .isEmpty();
    } finally {
      backend.unblock();
      started.destroyForcibly();
    }
  }

  private Throwable abandonedEmbeddedStart(Path scratch, ConsumersBackend backend, PidfdBinding pidfds) throws IOException {
    return abandonedEmbeddedStart(scratch, backend, pidfds, outer -> BwrapSandboxedProcessLauncher.exitAfterTheStart(outer, () -> pidfds));
  }

  private Throwable abandonedEmbeddedStart(Path scratch, ConsumersBackend backend, PidfdBinding pidfds,
      Function<Process, BackendExit> exits) throws IOException {
    return abandonedEmbeddedStart(scratch, backend, pidfds, exits, _ -> {});
  }

  private Throwable abandonedEmbeddedStart(Path scratch, ConsumersBackend backend, PidfdBinding pidfds,
      Function<Process, BackendExit> exits, Consumer<String> diagnostics) throws IOException {
    SessionProcessStarter starter = new SessionProcessStarter(Duration.ofMillis(300), serve -> SandboxThreads.namedDaemonThread(
        "starter-under-test", serve));
    CountDownLatch startMayEnd = new CountDownLatch(1);
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> starter.start(() -> {
      awaitQuietly(startMayEnd);
      TerminalBackendProcess started = new TerminalBackendProcess(backend);
      backend.recordFromNowOn();
      return started;
    }, exits))
        .openingBackendPidfdsThrough(pidfds);
    Throwable thrown = launched(scratch, host, diagnostics);
    startMayEnd.countDown();
    return thrown;
  }

  private static List<String> keptReportsOnceMade(List<String> reported) {
    long deadline = System.nanoTime() + Duration.ofSeconds(20)
        .toNanos();
    while (reported.stream()
        .noneMatch(line -> line.startsWith("kept sandbox session ")) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }
    return reported.stream()
        .filter(line -> line.startsWith("kept sandbox session "))
        .toList();
  }

  private List<String> entriesOnceReleased(BooleanSupplier alsoDone) throws IOException {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    List<String> left = entries();
    while ((!left.isEmpty() || !alsoDone.getAsBoolean()) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
      left = entries();
    }
    return left;
  }

  private static Throwable launchedWithin(Path scratch, BwrapLaunchHost host) throws Exception {
    List<Throwable> thrown = new CopyOnWriteArrayList<>();
    Thread launch = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          try {
            thrown.add(launched(scratch, host, _ -> {}));
          } catch (IOException failed) {
            thrown.add(failed);
          }
        });
    assertThat(launch.join(Duration.ofSeconds(20)))
        .isTrue();
    return thrown.getFirst();
  }

  private static void awaitQuietly(CountDownLatch latch) {
    boolean interrupted = false;
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  @Test
  void launchChecksTheInstallAfterTheRefusalAndBeforeItOpensTheSession(@TempDir Path scratch) throws IOException {
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> new ForcedStubProcess(Optional.empty()));

    launched(scratch, host, message -> {
      if (message.startsWith("sandboxed process started")) {
        throw new IllegalStateException("stop after the start");
      }
    });

    assertThat(host.calls())
        .startsWith("refuse", "install", "open");
  }

  @Test
  void launchFailingWithAnErrorStopsItsProxyAndClosesItsSession(@TempDir Path scratch) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    List<Path> ports = new ArrayList<>();
    StubError failure = new StubError();

    Throwable thrown = launched(scratch, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {},
        () -> new ForcedStubProcess(Optional.empty())), message -> {
          recordSocket(message, ports);
          if (message.startsWith("sandboxed process started")) {
            throw failure;
          }
        });

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(ports)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void launchWhoseUnloadFailsWithAnErrorStillReleasesTheSessionLockForLaterSweep(@TempDir Path scratch) throws IOException {
    launched(scratch, new StubBwrapLaunchHost(sessions, () -> {
      throw new StubError();
    }, () -> {}, () -> new ForcedStubProcess(Optional.empty())), message -> {
      if (message.startsWith("sandboxed process started")) {
        throw new IllegalStateException("stop after the start");
      }
    });
    List<String> kept = entries();
    AtomicInteger swept = new AtomicInteger();
    BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(),
        swept::incrementAndGet), message -> {});

    assertThat(kept)
        .singleElement()
        .satisfies(root -> assertThat(AppArmorSessionProfileNames.isSessionId(root))
            .isTrue());
    assertThat(swept)
        .hasValue(1);
  }

  @Test
  void releaseWhoseRelayStopFailsStillStopsTheProxyAndClosesTheSession(@TempDir Path scratch) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    List<Path> proxyPorts = new ArrayList<>();
    List<Integer> relayPorts = new ArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");
    IllegalStateException relayStopFailure = new IllegalStateException("diagnostics failed on the relay stop");

    Throwable thrown = launched(withControlPlane(scratch), new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {},
        () -> new ForcedStubProcess(Optional.empty())), message -> {
          recordSocket(message, proxyPorts);
          recordPort(message, "control-plane relay started port=", relayPorts);
          if (message.startsWith("sandboxed process started")) {
            throw startedFailure;
          }
          if (message.startsWith("control-plane relay stopped")) {
            throw relayStopFailure;
          }
        });

    assertThat(thrown)
        .isSameAs(startedFailure)
        .hasSuppressedException(relayStopFailure);
    assertThat(proxyPorts)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(relayPorts)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void releaseWhoseProcessDestroyFailsReportsItAndStillStopsTheRelayAndProxyAndClosesTheSession(@TempDir Path scratch)
      throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    List<Path> proxyPorts = new ArrayList<>();
    List<Integer> relayPorts = new ArrayList<>();
    List<String> stopLines = new CopyOnWriteArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");
    IllegalStateException destroyFailure = new IllegalStateException("destroy refused");

    Throwable thrown = launched(withControlPlane(scratch), new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {},
        () -> new ForcedStubProcess(Optional.of(destroyFailure), true)), message -> {
          recordSocket(message, proxyPorts);
          recordPort(message, "control-plane relay started port=", relayPorts);
          if (message.startsWith("the stop of sandboxed process")) {
            stopLines.add(message);
          }
          if (message.startsWith("sandboxed process started")) {
            throw startedFailure;
          }
        });

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(thrown.getSuppressed())
        .isEmpty();
    assertThat(stopLines)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .endsWith("failed, and its end was confirmed: " + destroyFailure));
    assertThat(proxyPorts)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(relayPorts)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void closeWhoseStopReportsFailStillStopsTheRelayAndProxyClosesTheSessionAndThrowsTheFirstReportFailure(
      @TempDir Path scratch
  ) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    List<Path> proxyPorts = new ArrayList<>();
    List<Integer> relayPorts = new ArrayList<>();
    IllegalStateException relayStopFailure = new IllegalStateException("diagnostics failed on the relay stop");
    IllegalStateException proxyStopFailure = new IllegalStateException("diagnostics failed on the proxy stop");
    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(message -> {
      recordSocket(message, proxyPorts);
      recordPort(message, "control-plane relay started port=", relayPorts);
      if (message.startsWith("control-plane relay stopped")) {
        throw relayStopFailure;
      }
      if (message.startsWith("proxy stopped")) {
        throw proxyStopFailure;
      }
    }, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> new ForcedStubProcess(Optional.empty())));
    SandboxedProcess launched = launcher.launch(withControlPlane(scratch));

    Throwable thrown = catchThrowable(launched::close);

    assertThat(thrown)
        .isSameAs(relayStopFailure)
        .hasSuppressedException(proxyStopFailure);
    assertThat(proxyPorts)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(relayPorts)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
    assertThat(unloads)
        .hasValue(1);
    assertThat(entries())
        .isEmpty();
  }

  @Test
  void relayStopLineOfTheLaunchedProcessArrivesOnlyAfterTheUnload(@TempDir Path scratch) throws IOException {
    AtomicInteger unloads = new AtomicInteger();
    List<Integer> unloadsAtTheRelayStop = new ArrayList<>();
    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(message -> {
      if (message.startsWith("control-plane relay stopped")) {
        unloadsAtTheRelayStop.add(unloads.get());
      }
    }, new StubBwrapLaunchHost(sessions, unloads::incrementAndGet, () -> {}, () -> new ForcedStubProcess(Optional.empty())));
    SandboxedProcess launched = launcher.launch(withControlPlane(scratch));

    launched.close();

    assertThat(unloadsAtTheRelayStop)
        .containsExactly(1);
  }

  private static SandboxLaunchRequest withControlPlane(Path scratch) throws IOException {
    Path root = scratch.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:9"))
        .build();
  }

  private static void recordSocket(String message, List<Path> sockets) {
    String prefix = "proxy started unixDomainSocket=";
    if (message.startsWith(prefix)) {
      sockets.add(Path.of(message.substring(prefix.length())
          .strip()));
    }
  }

  private static boolean accepts(Path socket) {
    try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      return probe.connect(UnixDomainSocketAddress.of(socket));
    } catch (IOException refused) {
      return false;
    }
  }

  private static void recordPort(String message, String prefix, List<Integer> ports) {
    if (message.startsWith(prefix)) {
      ports.add(Integer.parseInt(message.substring(prefix.length())
          .split(" ")[0]));
    }
  }
}
