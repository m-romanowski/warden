package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessLauncherReleaseTest {

  @Test
  void launchWhoseDiagnosticsFailAfterItsProcessStartedDestroysTheProcessRemovesItsProfileAndStopsItsProxy(
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    AtomicReference<Process> started = new AtomicReference<>();
    List<Integer> ports = new ArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
      if (message.startsWith("sandboxed process started")) {
        throw startedFailure;
      }
    }, new StubSeatbeltLaunchHost(() -> {
      started.set(sleeping());
      return started.get();
    }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request));

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(exitedWithin(started.get()))
        .isTrue();
    assertThat(profiles())
        .isEqualTo(profilesBefore);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void launchWhoseStartFailsAfterItsProxyStartedStopsTheProxyAndRemovesItsProfile(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<String> diagnostics = new ArrayList<>();
    SandboxEstablishmentException startFailure = new SandboxEstablishmentException("start failed");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(diagnostics::add,
        new StubSeatbeltLaunchHost(() -> {
          throw startFailure;
        }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request));

    assertThat(thrown)
        .isSameAs(startFailure);
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("proxy stopped port="));
    assertThat(profiles())
        .isEqualTo(profilesBefore);
  }

  @Test
  void launchWhoseConsumerRefusesTheProxyStartedLineIsRefusedBeforeThePayloadStartsAndStopsTheProxy(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<Integer> ports = new ArrayList<>();
    AtomicInteger starts = new AtomicInteger();
    IllegalStateException startedFailure = new IllegalStateException("the consumer refused the proxy's start");
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
        throw startedFailure;
      }
    }, new StubSeatbeltLaunchHost(() -> {
      starts.incrementAndGet();
      return new ForcedStubProcess(Optional.empty());
    }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request(scratch)));

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(starts)
        .hasValue(0);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void failedLaunchCarriesTheConsumersFailuresOnTheProxyStopAndTheSessionCleanupAsSuppressed(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    IllegalStateException guardFailure = new IllegalStateException("the bind guard could not be set up");
    List<Throwable> refused = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:4555"))
        .build();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy stopped") || message.startsWith("macOS session cleanup")) {
        IllegalStateException failure = new IllegalStateException("the consumer refused " + message);
        refused.add(failure);
        throw failure;
      }
    }, new StubSeatbeltLaunchHost(() -> new MacOsSessionProcess(new StubProcess(), signal -> false),
        timeouts -> {
          throw guardFailure;
        }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request));

    assertThat(refused)
        .extracting(Throwable::getMessage)
        .anySatisfy(message -> assertThat(message)
            .startsWith("the consumer refused proxy stopped port="))
        .anySatisfy(message -> assertThat(message)
            .startsWith("the consumer refused macOS session cleanup scans="));
    assertThat(thrown)
        .isSameAs(guardFailure);
    assertThat(thrown.getSuppressed())
        .containsAll(refused);
  }

  @Test
  void forcedDestroyThrowsTheConsumersFailureOnTheSessionCleanupLine(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    IllegalStateException cleanupFailure = new IllegalStateException("the consumer refused the session cleanup");
    AtomicInteger refusals = new AtomicInteger(1);
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("macOS session cleanup scans=") && refusals.getAndDecrement() > 0) {
        throw cleanupFailure;
      }
    }, new StubSeatbeltLaunchHost(() -> new MacOsSessionProcess(new StubProcess(), signal -> false)));
    SandboxedProcess launched = launcher.launch(request(scratch));

    Throwable thrown;
    try {
      thrown = catchThrowable(launched::destroyForcibly);
    } finally {
      launched.close();
    }

    assertThat(thrown)
        .isSameAs(cleanupFailure);
  }

  static Stream<Arguments> profileWriteFailures() {
    return Stream.of(
        Arguments.of("an I/O failure", new IOException("no space left on the device")),
        Arguments.of("an error", new StubError()),
        Arguments.of("a runtime failure", new IllegalStateException("the write was refused"))
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("profileWriteFailures")
  void launchWhoseProfileWriteFailsLeavesNoProfileStartsNothingAndStopsTheProxy(
      String shape,
      Throwable writeFailure,
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<String> diagnostics = new ArrayList<>();
    AtomicInteger starts = new AtomicInteger();
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(diagnostics::add, new SeatbeltLaunchHost() {
      @Override
      public void refuseWhereForbidden(Path sandboxExec) {
        return;
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
          LongConsumer enrollRoot) {
        starts.incrementAndGet();
        enrollRoot.accept(TestLaunchServices.ENROLLED_ROOT);
        return new ForcedStubProcess(Optional.empty());
      }

      @Override
      public MacOsLaunchServices services() {
        return TestLaunchServices.stubbed();
      }

      @Override
      public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
        throw new UnsupportedOperationException("no guard without a control plane");
      }

      @Override
      public Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
        return UserTemporaryDirectories.ofThisUser();
      }

      @Override
      public void writeProfile(SeekableByteChannel channel, String text) throws IOException {
        channel.write(ByteBuffer.wrap(text.substring(0, text.length() / 2)
            .getBytes(StandardCharsets.UTF_8)));
        LaunchCleanup.throwIfPresent(writeFailure);
      }
    });

    Throwable thrown = catchThrowable(() -> launcher.launch(requestTooLargeForTheProfileAsText(scratch)));

    if (writeFailure instanceof IOException) {
      assertThat(thrown)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasCause(writeFailure);
    } else {
      assertThat(thrown)
          .isSameAs(writeFailure);
    }
    assertThat(starts)
        .hasValue(0);
    assertThat(profiles())
        .isEqualTo(profilesBefore);
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("proxy stopped port="));
  }

  @Test
  void closeRemovesTheProfileFileTheLaunchHandedOver(@TempDir Path scratchParameter) throws IOException {
    OsSandboxedProcess process = releasable(scratchParameter, _ -> {});
    final List<String> before = profileFilesIn(scratchParameter);

    process.close();

    assertThat(before)
        .hasSize(1);
    assertThat(profileFilesIn(scratchParameter))
        .isEmpty();
  }

  @Test
  void launchWhoseProcessObjectCannotBeBuiltKillsTheWholeTreeStopsTheProxyAndRemovesTheProfile(@TempDir Path scratchParameter)
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    List<String> diagnostics = new ArrayList<>();
    IllegalStateException guardFailure = new IllegalStateException("the bind guard could not be set up");
    AtomicReference<Process> started = new AtomicReference<>();
    List<ProcessHandle> children = new CopyOnWriteArrayList<>();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:4555"))
        .build();
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(diagnostics::add,
        new StubSeatbeltLaunchHost(() -> {
          Process process = startedWithTwoChildren();
          started.set(process);
          children.addAll(process.children()
              .toList());
          return process;
        }, timeouts -> {
          throw guardFailure;
        }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request));

    assertThat(thrown)
        .isSameAs(guardFailure);
    assertThat(children)
        .hasSize(2);
    assertThat(started.get()
        .waitFor(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(children)
        .allSatisfy(child -> assertThat(child.onExit()
            .get(5, TimeUnit.SECONDS)
            .isAlive())
            .isFalse());
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("proxy stopped port="));
    assertThat(profiles())
        .isEqualTo(profilesBefore);
  }

  private static Process startedWithTwoChildren() {
    try {
      Process process = TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 30 & /bin/sleep 30 & wait"));
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (process.children()
          .count() < 2 && System.nanoTime() - deadline < 0) {
        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
      }
      return process;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static Stream<Arguments> startedReportFailures() {
    return Stream.of(
        Arguments.of("a runtime failure", new IllegalStateException("diagnostics failed after the start")),
        Arguments.of("an error", new StubError()),
        Arguments.of("a checked failure", new CheckedFailure("a consumer written in Kotlin may throw this"))
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("startedReportFailures")
  void launchWhoseDiagnosticsFailAfterItsProcessForkedDestroysTheChildrenAsCloseDoes(
      String shape,
      Throwable startedFailure,
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    AtomicReference<Process> started = new AtomicReference<>();
    List<ProcessHandle> children = new ArrayList<>();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("sandboxed process started")) {
        children.addAll(childrenOnceForked(started.get()));
        rethrow(startedFailure);
      }
    }, new StubSeatbeltLaunchHost(() -> {
      started.set(forking());
      return started.get();
    }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request(scratch)));

    assertThat(thrown)
        .isSameAs(startedFailure);
    assertThat(children)
        .hasSize(2)
        .allSatisfy(child -> assertThat(goneWithin(child))
            .isTrue());
    assertThat(exitedWithin(started.get()))
        .isTrue();
  }

  @Test
  void launchFailingOnItsStartedReportAsksThePayloadToStopAsCloseDoes(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path marker = scratch.resolve("termed");
    AtomicReference<Process> started = new AtomicReference<>();
    List<ProcessHandle> forked = new ArrayList<>();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("sandboxed process started")) {
        forked.addAll(childrenOnceForked(started.get(), 1));
        awaitFile(Path.of(marker + ".ready"));
        throw new IllegalStateException("diagnostics failed after the start");
      }
    }, new StubSeatbeltLaunchHost(() -> {
      started.set(trapping(marker));
      return started.get();
    }));

    Throwable thrown = catchThrowable(() -> launcher.launch(request(scratch)));
    forked.forEach(ProcessHandle::destroyForcibly);

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class);
    assertThat(forked)
        .hasSize(1);
    assertThat(marker)
        .hasContent("termed");
  }

  @Test
  void guardOfLaunchedProcessDestroysItsWholeTree(@TempDir Path scratchParameter) throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Process direct = TestProcesses.start(List.of("/bin/sh", "-c", "/usr/bin/perl -MIO::Socket::INET -e '"
        + "$| = 1; my $s = IO::Socket::INET->new(LocalAddr => $ARGV[0], LocalPort => 0, Listen => 1)"
        + " or die; print qq(listening $$ ), $s->sockport, qq(\\n); sleep 30' 0.0.0.0 & wait"));
    String[] listening = new BufferedReader(new InputStreamReader(direct.getInputStream(), StandardCharsets.US_ASCII))
        .readLine()
        .split(" ");
    ProcessHandle child = ProcessHandle.of(Long.parseLong(listening[1]))
        .orElseThrow();
    int port = Integer.parseInt(listening[2]);
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + port))
        .build();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {},
        new StubSeatbeltLaunchHost(() -> direct));

    try (SandboxedProcess launched = launcher.launch(request)) {
      assertThat(exitedWithin(direct))
          .isTrue();
      assertThat(goneWithin(child))
          .isTrue();
    } finally {
      ProcessTree.destroyTreeForcibly(direct);
    }
  }

  @Test
  void treeReleaseWalksTheDescendantsBeforeTheDirectProcessDies() {
    List<String> calls = new ArrayList<>();
    Process process = new Process() {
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
        throw new IllegalThreadStateException();
      }

      @Override
      public void destroy() {
        return;
      }

      @Override
      public Process destroyForcibly() {
        calls.add("kill");
        return this;
      }

      @Override
      public Stream<ProcessHandle> descendants() {
        calls.add("walk");
        return Stream.empty();
      }
    };

    ProcessTree.destroyTreeForcibly(process);

    assertThat(calls)
        .containsExactly("walk", "kill");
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

  private static Process forking() {
    try {
      return TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 30 & /bin/sleep 30 & wait"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  private static List<ProcessHandle> childrenOnceForked(Process process) {
    return childrenOnceForked(process, 2);
  }

  private static List<ProcessHandle> childrenOnceForked(Process process, int expected) {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    List<ProcessHandle> children = process.children()
        .toList();
    while (children.size() < expected && System.nanoTime() < deadline) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(20));
      children = process.children()
          .toList();
    }
    return children;
  }

  private static boolean goneWithin(ProcessHandle process) {
    try {
      process.onExit()
          .get(10, TimeUnit.SECONDS);
      return true;
    } catch (ExecutionException | TimeoutException _) {
      process.destroyForcibly();
      return false;
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      process.destroyForcibly();
      return false;
    }
  }

  private static void rethrow(Throwable failure) {
    if (failure instanceof CheckedFailure checked) {
      checked.throwUndeclared();
    }
    if (failure instanceof Error error) {
      throw error;
    }
    throw (RuntimeException) failure;
  }

  private static List<String> profileFilesIn(Path scratchParameter) throws IOException {
    try (Stream<Path> entries = Files.list(scratchParameter.toRealPath())) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .filter(name -> name.startsWith("profile-") && name.endsWith(".sb"))
          .toList();
    }
  }

  private static Set<String> profiles() throws IOException {
    return SeatbeltProfileFiles.ofThisUser();
  }

  private static Process sleeping() {
    try {
      return TestProcesses.start(List.of("/bin/sleep", "30"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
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

  @Test
  void releaseWhoseProcessDestroyFailsRemovesTheProfileAndKeepsTheProxy(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<Integer> ports = new ArrayList<>();
    IllegalStateException startedFailure = new IllegalStateException("diagnostics failed after the start");
    IllegalStateException destroyFailure = new IllegalStateException("destroy refused");
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
      if (message.startsWith("sandboxed process started")) {
        throw startedFailure;
      }
    }, new StubSeatbeltLaunchHost(() -> new ForcedStubProcess(Optional.of(destroyFailure), true)));

    Throwable thrown = catchThrowable(() -> launcher.launch(request(scratch)));

    assertThat(thrown)
        .isSameAs(startedFailure)
        .hasSuppressedException(destroyFailure);
    assertThat(profiles())
        .isEqualTo(profilesBefore);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isTrue());
  }

  @Test
  void launchFailingWithAnErrorStopsItsProxy(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<Integer> ports = new ArrayList<>();
    StubError failure = new StubError();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
      if (message.startsWith("sandboxed process started")) {
        throw failure;
      }
    }, new StubSeatbeltLaunchHost(() -> new ForcedStubProcess(Optional.empty())));

    Throwable thrown = catchThrowable(() -> launcher.launch(request(scratch)));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void closeWhoseProxyStopReportFailsStillRemovesTheProfileAndThrowsTheReportFailure(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<Integer> ports = new ArrayList<>();
    IllegalStateException stopFailure = new IllegalStateException("diagnostics failed on the proxy stop");
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
      if (message.startsWith("proxy stopped")) {
        throw stopFailure;
      }
    }, new StubSeatbeltLaunchHost(() -> new ForcedStubProcess(Optional.empty())));
    SandboxedProcess launched = launcher.launch(request(scratch));

    Throwable thrown = catchThrowable(launched::close);

    assertThat(thrown)
        .isSameAs(stopFailure);
    assertThat(profiles())
        .isEqualTo(profilesBefore);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void closeWhoseConsumerThrowsCheckedFailureOnTheProxyStopStillRemovesTheProfileAndThrowsItAsItself(
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");
    Set<String> profilesBefore = profiles();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy stopped")) {
        checked.throwUndeclared();
      }
    }, new StubSeatbeltLaunchHost(() -> new ForcedStubProcess(Optional.empty())));
    SandboxedProcess launched = launcher.launch(request(scratch));

    Throwable thrown = catchThrowable(launched::close);

    assertThat(thrown)
        .isSameAs(checked);
    assertThat(profiles())
        .isEqualTo(profilesBefore);
  }

  @Test
  void twoConcurrentClosesAndThenThirdStopTheProxyOnce(@TempDir Path scratchParameter) throws Exception {
    AtomicInteger proxyStops = new AtomicInteger();
    OsSandboxedProcess process = releasable(scratchParameter, message -> {
      if (message.startsWith("proxy stopped")) {
        proxyStops.incrementAndGet();
      }
    });
    Thread first = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    Thread second = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    first.join(Duration.ofSeconds(10));
    second.join(Duration.ofSeconds(10));

    catchThrowable(process::close);

    assertThat(proxyStops)
        .hasValue(1);
  }

  @Test
  void closeAndForcedDestroyFromTheDiagnosticsConsumerDuringTheReleaseReturnAndRunNothingAgain(@TempDir Path scratchParameter)
      throws Exception {
    AtomicInteger proxyStops = new AtomicInteger();
    AtomicReference<OsSandboxedProcess> self = new AtomicReference<>();
    ScriptedProcess direct = new ScriptedProcess(false, Stream::empty);
    OsSandboxedProcess process = releasable(scratchParameter, direct, message -> {
      if (message.startsWith("proxy stopped") && proxyStops.incrementAndGet() < 20) {
        catchThrowable(self.get()::close);
        catchThrowable(self.get()::destroyForcibly);
      }
    });
    self.set(process);

    boolean returned = Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(process::close))
        .join(Duration.ofSeconds(10));

    assertThat(returned)
        .isTrue();
    assertThat(proxyStops)
        .hasValue(1);
  }

  @Test
  void forcedDestroyOnAnotherThreadDuringTheReleaseKillsWithoutWaitingForIt(@TempDir Path scratchParameter) throws Exception {
    CountDownLatch releasing = new CountDownLatch(1);
    CountDownLatch finish = new CountDownLatch(1);
    ScriptedProcess direct = new ScriptedProcess(false, Stream::empty);
    OsSandboxedProcess process = releasable(scratchParameter, direct, message -> {
      if (message.startsWith("proxy stopped")) {
        releasing.countDown();
        try {
          finish.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException _) {
          Thread.currentThread()
              .interrupt();
        }
      }
    });
    Thread closing = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    assertThat(releasing.await(5, TimeUnit.SECONDS))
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
  void forcedDestroyFromTheDiagnosticsConsumerDuringTheReleaseStillKillsTheTree(@TempDir Path scratchParameter) throws Exception {
    AtomicInteger killedBeforeTheProxyStopped = new AtomicInteger(-1);
    AtomicReference<OsSandboxedProcess> self = new AtomicReference<>();
    ScriptedProcess direct = new ScriptedProcess(false, Stream::empty);
    OsSandboxedProcess process = releasable(scratchParameter, direct, message -> {
      if (message.startsWith("proxy stopped")) {
        killedBeforeTheProxyStopped.set(direct.killed.get());
        self.get()
            .destroyForcibly();
      }
    });
    self.set(process);

    catchThrowable(process::close);

    assertThat(killedBeforeTheProxyStopped)
        .hasValue(0);
    assertThat(direct.killed)
        .hasValue(1);
  }

  private static OsSandboxedProcess releasable(Path scratchParameter, Consumer<String> diagnostics) throws IOException {
    return releasable(scratchParameter, new ScriptedProcess(false, Stream::empty), diagnostics);
  }

  private static OsSandboxedProcess releasable(Path scratchParameter, Process direct, Consumer<String> diagnostics)
      throws IOException {
    Path profile = Files.createFile(scratchParameter.toRealPath()
        .resolve("profile-" + System.nanoTime() + ".sb"));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", diagnostics);
    return new OsSandboxedProcess(direct, TestReservations.unbudgeted(proxy), profile, Optional.empty(), diagnostics,
        SandboxTimeouts.defaults(), TestHostTools.netstatQueries(SandboxTimeouts.defaults()));
  }

  static SandboxLaunchRequest requestTooLargeForTheProfileAsText(Path scratch) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .environment("FAKE_LARGE_VALUE", "FAKE-DECOY-NOT-REAL-aaaa".repeat(OsSandboxedProcessLauncher.MACOS_ARGUMENT_LIMIT / 24))
        .build();
  }

  private static SandboxLaunchRequest request(Path scratch) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();
  }
}
