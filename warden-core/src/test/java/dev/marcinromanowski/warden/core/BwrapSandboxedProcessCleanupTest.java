package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxResource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class BwrapSandboxedProcessCleanupTest {

  private Path sessions;
  private final List<String> delivered = new CopyOnWriteArrayList<>();
  private final List<String> pidfdEvents = new CopyOnWriteArrayList<>();
  private final List<Runnable> afterTheRow = new CopyOnWriteArrayList<>();
  private final AtomicReference<CloseDiagnostics> buffer = new AtomicReference<>();

  @BeforeEach
  void openTheSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-cleanup-");
  }

  @AfterEach
  void removeTheSessionsDirectory() throws IOException {
    afterTheRow.forEach(Runnable::run);
    try (Stream<Path> walked = Files.walk(sessions)) {
      for (Path entry : walked.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  @Test
  void eachReleaseStepFailsUnderItsOwnResource() {
    IllegalStateException relay = new IllegalStateException("relay");
    IllegalStateException proxy = new IllegalStateException("proxy");
    IllegalStateException files = new IllegalStateException("files");
    IllegalStateException reservation = new IllegalStateException("reservation");

    Map<SandboxResource, Throwable> failures = LaunchCleanup.runEachTagged(BwrapSandboxedProcess.firstRelease(
        () -> {
          throw relay;
        }, () -> {
          throw proxy;
        }, () -> {
          throw files;
        }, () -> {
          throw reservation;
        }));

    assertThat(failures)
        .containsOnly(Map.entry(SandboxResource.CONTROL_PLANE, relay), Map.entry(SandboxResource.PROXY, proxy),
            Map.entry(SandboxResource.SESSION_FILES, files), Map.entry(SandboxResource.RESERVATION, reservation));
  }

  @Test
  void confirmedEndWhoseSessionFilesFailSurfacesThemOnceAndNeverRunsTheirStepAgain() {
    IllegalStateException unloadFailure = new IllegalStateException("the unload failed");
    AtomicInteger unloads = new AtomicInteger();
    BwrapSandboxedProcess process = rig()
        .unload(() -> {
          unloads.incrementAndGet();
          throw unloadFailure;
        })
        .build();

    Throwable first = catchThrowable(process::close);
    Throwable second = catchThrowable(process::close);

    assertThat(first)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.SESSION_FILES));
    assertThat(first.getSuppressed())
        .containsExactly(unloadFailure);
    assertThat(second)
        .isNull();
    assertThat(unloads)
        .hasValue(1);
  }

  @Test
  void failureOfAnUnconfirmedCloseIsRememberedAndSurfacesAtTheFirstConfirmedClose() {
    IllegalStateException unloadFailure = new IllegalStateException("the unload failed");
    AtomicBoolean readable = new AtomicBoolean();
    BwrapSandboxedProcess process = rig()
        .pidfd(() -> readable.get() ? PollOutcome.READABLE : PollOutcome.CLEAN)
        .unload(() -> {
          throw unloadFailure;
        })
        .build();

    Throwable unconfirmed = catchThrowable(process::close);
    readable.set(true);
    Throwable confirmed = catchThrowable(process::close);
    Throwable later = catchThrowable(process::close);

    assertThat(unconfirmed)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(unconfirmed.getSuppressed())
        .contains(unloadFailure);
    assertThat(confirmed)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.SESSION_FILES));
    assertThat(confirmed.getSuppressed())
        .containsExactly(unloadFailure);
    assertThat(later)
        .isNull();
  }

  @Test
  void proxyStopStillRunningIsRunAgainByEachLaterCloseUntilItStops() throws Exception {
    CountDownLatch stopMayEnd = new CountDownLatch(1);
    AtomicReference<Server> server = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .server(() -> {
          server.set(stoppingOnlyAfter(stopMayEnd));
          return server.get();
        })
        .build();
    afterTheRow.add(stopMayEnd::countDown);

    Throwable first = catchThrowable(process::close);
    Throwable second = catchThrowable(process::close);
    stopMayEnd.countDown();
    awaitStopped(server.get());
    Throwable third = catchThrowable(process::close);

    assertThat(List.of(first, second))
        .allSatisfy(thrown -> assertThat(thrown)
            .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
                .containsExactly(SandboxResource.PROXY)));
    assertThat(second.getSuppressed())
        .singleElement()
        .satisfies(failure -> assertThat(failure)
            .hasMessageStartingWith("Failed to stop sandbox proxy server within"));
    assertThat(third)
        .isNull();
  }

  @Test
  void confirmedCloseWhoseProxyRerunStopsItNamesNothingAfterAnUnconfirmedCloseWhoseProxyStopFailed() {
    CountDownLatch stopMayEnd = new CountDownLatch(1);
    AtomicReference<Server> server = new AtomicReference<>();
    AtomicBoolean readable = new AtomicBoolean();
    BwrapSandboxedProcess process = rig()
        .pidfd(() -> readable.get() ? PollOutcome.READABLE : PollOutcome.CLEAN)
        .server(() -> {
          server.set(stoppingOnlyAfter(stopMayEnd));
          return server.get();
        })
        .build();
    afterTheRow.add(stopMayEnd::countDown);

    final Throwable unconfirmed = catchThrowable(process::close);
    stopMayEnd.countDown();
    awaitStopped(server.get());
    readable.set(true);
    Throwable confirmed = catchThrowable(process::close);

    assertThat(unconfirmed)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(unconfirmed.getSuppressed())
        .anySatisfy(failure -> assertThat(failure)
            .hasMessageStartingWith("Failed to stop sandbox proxy server within"));
    assertThat(confirmed)
        .isNull();
  }

  @Test
  void proxyWhoseStopFailedReportsItsStopOnlyOnceaLaterCloseStopsIt() {
    CountDownLatch stopMayEnd = new CountDownLatch(1);
    AtomicReference<Server> server = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .server(() -> {
          server.set(stoppingOnlyAfter(stopMayEnd));
          return server.get();
        })
        .build();
    afterTheRow.add(stopMayEnd::countDown);

    catchThrowable(process::close);
    catchThrowable(process::close);
    final List<String> stoppedBeforeTheStop = stoppedLines();
    stopMayEnd.countDown();
    awaitStopped(server.get());
    catchThrowable(process::close);

    assertThat(stoppedBeforeTheStop)
        .isEmpty();
    assertThat(stoppedLines())
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("proxy stopped port="));
  }

  @Test
  void stopFailureOfaConfirmedEndIsAnAttendedLineAndTheCloseReturns() {
    IllegalStateException stopFailure = new IllegalStateException("the forced destroy failed");
    BwrapSandboxedProcess process = rig()
        .outer(new ForcedDestroyRefusedOnce(new ForcedStubProcess(Optional.empty(), true), stopFailure))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isNull();
    assertThat(delivered)
        .contains("the stop of sandboxed process pid=0 failed, and its end was confirmed: " + stopFailure);
  }

  @Test
  void stopErrorOfaConfirmedEndIsThrown() {
    OutOfMemoryError stopError = new OutOfMemoryError("the forced destroy failed");
    BwrapSandboxedProcess process = rig()
        .outer(new ForcedDestroyRefusedOnce(new ForcedStubProcess(Optional.empty(), true), () -> {
          throw stopError;
        }))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(stopError);
  }

  @Test
  void closeFromaProcessTheStopCallsOnTheClosingThreadThrows() {
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    AtomicReference<Throwable> inner = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .outer(new ForcedDestroyRefusedOnce(new ForcedStubProcess(Optional.empty(), true), () -> inner.set(catchThrowable(() -> self.get()
            .close()))))
        .build();
    self.set(process);

    Throwable outer = catchThrowable(process::close);

    assertThat(inner.get())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("warden cannot close sandboxed process pid=0 from inside its own close on ");
    assertThat(outer)
        .isNull();
  }

  @Test
  void closeFromTheDeliveryOfItsOwnLinesRepeatsTheVerdictWithoutRunningAgain() {
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    AtomicReference<Throwable> inner = new AtomicReference<>();
    AtomicInteger unloads = new AtomicInteger();
    IllegalStateException unloadFailure = new IllegalStateException("the unload failed");
    BwrapSandboxedProcess process = rig()
        .unload(() -> {
          unloads.incrementAndGet();
          throw unloadFailure;
        })
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            inner.set(catchThrowable(() -> self.get()
                .close()));
          }
        })
        .build();
    self.set(process);

    Throwable outer = catchThrowable(process::close);

    assertThat(outer)
        .isInstanceOf(SandboxCleanupIncompleteException.class);
    assertThat(inner.get())
        .isSameAs(outer);
    assertThat(unloads)
        .hasValue(1);
  }

  private List<String> stoppedLines() {
    return delivered.stream()
        .filter(line -> line.startsWith("proxy stopped"))
        .toList();
  }

  private static void awaitStopped(Server server) {
    long deadline = System.nanoTime() + Duration.ofSeconds(5)
        .toNanos();
    while (!server.isStopped() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }
  }

  private static Server stoppingOnlyAfter(CountDownLatch stopMayEnd) {
    QueuedThreadPool pool = new QueuedThreadPool();
    pool.setStopTimeout(100);
    pool.setDaemon(true);
    return new Server(pool) {
      @Override
      protected void doStop() throws Exception {
        stopMayEnd.await();
        super.doStop();
      }
    };
  }

  private VerdictRig rig() {
    return new VerdictRig(sessions, delivered, pidfdEvents, afterTheRow, buffer);
  }
}
