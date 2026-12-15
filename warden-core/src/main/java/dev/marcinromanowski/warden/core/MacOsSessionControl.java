package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongConsumer;

final class MacOsSessionControl {
  private static final Duration CONTROL_TIMEOUT = Duration.ofSeconds(10);
  private final RandomAccessFile input;
  private final RandomAccessFile output;
  private final CompletableFuture<Void> connected = new CompletableFuture<>();
  private final CompletableFuture<String> ready = new CompletableFuture<>();
  private final CompletableFuture<Integer> exit = new CompletableFuture<>();
  private final CompletableFuture<Void> closed = new CompletableFuture<>();
  private final LinkedBlockingQueue<String> replies = new LinkedBlockingQueue<>();
  private final LinkedBlockingQueue<String> terminalReplies = new LinkedBlockingQueue<>();
  private long terminalSequence;
  private final LongConsumer enrollRoot;
  private long enrolledPid;
  private volatile long pid;
  private volatile boolean embedded;
  private boolean finished;
  private volatile boolean cleanupAcknowledged;
  private volatile java.util.List<MacOsProcessIdentity> helpers = java.util.List.of();
  private volatile SandboxEstablishmentException monitorFailure;
  private final Consumer<String> notices;
  private final Duration replyTimeout;
  private volatile boolean readingStopped;
  private Thread shutdownHook;
  private final java.util.concurrent.atomic.AtomicBoolean pipesClosed = new java.util.concurrent.atomic.AtomicBoolean();

  private MacOsSessionControl(RandomAccessFile input, RandomAccessFile output, LongConsumer enrollRoot, Duration replyTimeout) {
    this.enrollRoot = enrollRoot;
    this.notices = MonitorEnrollment.noticesOf(enrollRoot);
    this.replyTimeout = replyTimeout;
    this.input = input;
    this.output = output;
    Thread.ofVirtual()
        .name("warden-macos-monitor")
        .start(this::readState);
  }

  static Process start(ProcessBuilder builder, Path directory, Duration timeout, MacOsMonitorStarter starter) throws IOException {
    return start(builder, directory, timeout, starter, TerminalMode.NONE);
  }

  static Process start(ProcessBuilder builder, Path directory, Duration timeout, MacOsMonitorStarter starter,
      TerminalMode terminalMode) throws IOException {
    return start(builder, directory, timeout, starter, terminalMode, _ -> {});
  }

  static Process start(ProcessBuilder builder, Path directory, Duration timeout, MacOsMonitorStarter starter,
      TerminalMode terminalMode, LongConsumer enrollRoot) throws IOException {
    return start(builder, directory, timeout, starter, terminalMode, enrollRoot, MacOsSessionProcess::exitReadOf);
  }

  static Process start(ProcessBuilder builder, Path directory, Duration timeout, MacOsMonitorStarter starter,
      TerminalMode terminalMode, LongConsumer enrollRoot, Function<Process, BackendExit> exitRead) throws IOException {
    return start(builder, directory, timeout, starter, terminalMode, enrollRoot, new MonitorReads(exitRead, CONTROL_TIMEOUT));
  }

  static Process start(ProcessBuilder builder, Path directory, Duration timeout, MacOsMonitorStarter starter,
      TerminalMode terminalMode, LongConsumer enrollRoot, MonitorReads reads) throws IOException {
    Path temporary = directory == null ? Files.createTempDirectory(Path.of("/private/tmp"), "warden-control-") : null;
    Path parent = temporary == null ? controlDirectory(directory) : temporary;
    Path endpoint = parent.resolve(endpointName());
    Path commands = Path.of(endpoint + "-in");
    Path states = Path.of(endpoint + "-out");
    Process monitor = null;
    BackendExit exit = null;
    MacOsSessionControl control = null;
    try {
      builder.command(MacOsProcessGroup.wrap(builder.command(), builder.environment(), endpoint.toString(), terminalMode, timeout));
      monitor = starter.start(builder);
      exit = exitOf(monitor, reads);
      long deadline = System.nanoTime() + timeout.toNanos();
      while (!Files.exists(commands) || !Files.exists(states)) {
        if (exit.ended()) {
          throw new SandboxEstablishmentException("macOS process monitor refused before exec (exit " + exit.exitStatus()
              .stream()
              .mapToObj(String::valueOf)
              .findFirst()
              .orElse("status unread") + "): " + startupOutput(builder));
        }
        pauseBeforeHandover(deadline);
      }
      RandomAccessFile commandPipe = openPipe(commands);
      try {
        RandomAccessFile statePipe = openPipe(states);
        control = new MacOsSessionControl(statePipe, commandPipe, enrollRoot, reads.replyTimeout());
      } catch (IOException | RuntimeException | Error failure) {
        commandPipe.close();
        throw failure;
      }
      control.awaitConnected(deadline);
      Files.delete(commands);
      Files.delete(states);
      if (temporary != null) {
        Files.delete(temporary);
      }
      if (terminalMode != TerminalMode.NONE) {
        control.registerShutdownHook();
      }
      control.write("OPEN");
      try {
        control.awaitReady(deadline);
      } catch (SandboxLaunchInterruptedException interrupted) {
        throw interrupted;
      } catch (SandboxEstablishmentException failure) {
        throw new SandboxEstablishmentException(failure.getMessage() + ": " + startupOutput(builder), failure);
      }
      MacOsSessionControl established = control;
      control.helpers.getFirst()
          .handle()
          .onExit()
          .thenRun(established::notifyMonitorExit);
      control.write("OBSERVED");
      return new MacOsSessionProcess(monitor, control, exit);
    } catch (RuntimeException | IOException | Error failure) {
      MacOsSessionControl failedControl = control;
      BackendExit failedMonitor = exit;
      ResourceCleanup.afterFailure(failure,
          () -> {
            if (failedControl != null) {
              failedControl.closeChannel();
            }
          },
          () -> {
            if (failedMonitor != null) {
              SessionProcessTermination.stop(failedMonitor, CONTROL_TIMEOUT);
            }
          },
          () -> {
            if (failedMonitor != null) {
              try {
                requireEnded(failedMonitor);
              } finally {
                failedMonitor.close();
              }
            }
          },
          () -> removeControlPath(commands),
          () -> removeControlPath(states),
          () -> {
            if (temporary != null) {
              removeControlPath(temporary);
            }
          });
      throw failure;
    }
  }

  private static void requireEnded(BackendExit monitor) {
    if (monitor.ended()) {
      return;
    }
    if (monitor instanceof HandleBackendExit) {
      throw new SandboxEstablishmentException("could not confirm that macOS process monitor " + monitor.identity()
          + " ended after the failed start's stop");
    }
    throw new SandboxEstablishmentException("macOS process monitor " + monitor.identity()
        + " did not end after the failed start's stop");
  }

  private static BackendExit exitOf(Process monitor, MonitorReads reads) {
    try {
      return reads.exitRead()
          .apply(monitor);
    } catch (RuntimeException | Error unread) {
      if (monitor instanceof TerminalBackendProcess backend) {
        return new HandleBackendExit(monitor.pid(), backend.retainedHandle());
      }
      return BackendExit.of(monitor);
    }
  }

  static String endpointOf(Path directory) {
    return directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY)
        .resolve(endpointName())
        .toString();
  }

  private static String endpointName() {
    return "m" + java.util.UUID.randomUUID()
        .toString()
        .replace("-", "")
        .substring(0, 15);
  }

  private static Path controlDirectory(Path directory) throws IOException {
    Path control = directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY);
    try {
      Files.createDirectory(control,
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    } catch (FileAlreadyExistsException ignored) {
      return LauncherSessionDirectory.verifyAttributes(control);
    }
    return LauncherSessionDirectory.verifyAttributes(control);
  }

  private void registerShutdownHook() {
    shutdownHook = Thread.ofPlatform()
        .name("warden-terminal-shutdown")
        .unstarted(() -> {
          try {
            finish();
          } catch (RuntimeException ignored) {
            closeChannel();
          }
        });
    Runtime.getRuntime()
        .addShutdownHook(shutdownHook);
  }

  private static void removeControlPath(Path path) {
    try {
      Files.deleteIfExists(path);
    } catch (IOException failure) {
      throw new java.io.UncheckedIOException("Cannot remove macOS monitor control path " + path, failure);
    }
  }

  private static RandomAccessFile openPipe(Path path) throws IOException {
    int mode = ((Number) Files.getAttribute(path, "unix:mode"))
        .intValue();
    if ((mode & 0170000) != 0010000 || (mode & 0777) != 0600) {
      throw new SandboxEstablishmentException("macOS process monitor requires an owner-only FIFO");
    }
    return new RandomAccessFile(path.toFile(), "rw");
  }

  private static String startupOutput(ProcessBuilder builder) {
    if (builder.redirectOutput()
        .type() != ProcessBuilder.Redirect.Type.WRITE
        && builder.redirectOutput()
            .type() != ProcessBuilder.Redirect.Type.APPEND) {
      return "interpreter exited without a successful exec handshake";
    }
    try (var input = Files.newInputStream(builder.redirectOutput()
        .file()
        .toPath())) {
      return new String(input.readNBytes(4096), StandardCharsets.UTF_8)
          .strip();
    } catch (IOException failure) {
      return failure.getMessage();
    }
  }

  private static void pauseBeforeHandover(long deadline) {
    if (System.nanoTime() >= deadline) {
      throw new SandboxEstablishmentException("macOS process monitor timed out before exec handover");
    }
    try {
      TimeUnit.MILLISECONDS.sleep(2);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw LaunchInterrupts.refused("while the macOS process monitor handed over its exec", failure);
    }
  }

  private void awaitConnected(long deadline) {
    try {
      connected.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw LaunchInterrupts.refused("while the macOS process monitor handed over its control", failure);
    } catch (ExecutionException | TimeoutException failure) {
      throw new SandboxEstablishmentException("macOS process monitor refused control handover: " + failure.getMessage(), failure);
    }
  }

  private void awaitReady(long deadline) {
    try {
      ready.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw LaunchInterrupts.refusedOnceThePayloadMayRun("while the macOS process monitor handed over its exec", failure);
    } catch (ExecutionException | TimeoutException failure) {
      throw new SandboxEstablishmentException("macOS process monitor refused exec handover: " + failure.getMessage(), failure);
    }
  }

  boolean isHelper(ProcessHandle handle) {
    return helpers.stream()
        .anyMatch(identity -> identity.matches(handle));
  }

  long pid() {
    return pid;
  }

  boolean embedded() {
    return embedded;
  }

  boolean awaitTerminalCleanup(long timeout, TimeUnit unit) throws InterruptedException {
    try {
      closed.get(Math.max(0, timeout), unit);
      return true;
    } catch (ExecutionException ignored) {
      return true;
    } catch (TimeoutException ignored) {
      return false;
    }
  }

  CompletableFuture<Integer> exit() {
    return exit;
  }

  synchronized EmbeddedTerminalState terminalState() {
    if (!embedded || finished || closed.isDone()) {
      return EmbeddedTerminalState.UNAVAILABLE;
    }
    try {
      long sequence = ++terminalSequence;
      write("TSTATE " + sequence);
      String[] reply = awaitTerminalReply(sequence);
      return reply[0].equals("TSTATE") ? EmbeddedTerminalState.valueOf(reply[2]) : EmbeddedTerminalState.UNAVAILABLE;
    } catch (RuntimeException failure) {
      return EmbeddedTerminalState.UNAVAILABLE;
    }
  }

  synchronized void resumeTerminal() {
    if (!embedded || finished || closed.isDone()) {
      throw new SandboxEstablishmentException("Embedded terminal monitor is no longer available");
    }
    long sequence = ++terminalSequence;
    write("TRESUME " + sequence);
    String[] reply = awaitTerminalReply(sequence);
    if (reply[0].equals("TERROR")) {
      throw refusal("ERROR " + reply[2]);
    }
    if (!reply[0].equals("TRESUME") || !reply[2].equals("1")) {
      throw new SandboxEstablishmentException("Embedded terminal continuation refused");
    }
  }

  synchronized boolean signal(String signal) {
    if (finished || closed.isDone()) {
      return false;
    }
    write(signal.substring(1));
    String reply = awaitReply();
    if (reply.equals("EOF") && (cleanupAcknowledged || (embedded && signal.equals("-KILL")))) {
      return false;
    }
    if (reply.startsWith("ERROR ")) {
      throw refusal(reply);
    }
    if (!reply.startsWith("ACK ")) {
      throw new SandboxEstablishmentException("macOS session process-group step refused: " + reply);
    }
    return reply.equals("ACK 1");
  }

  synchronized void finish() {
    if (finished) {
      return;
    }
    finished = true;
    try {
      if (!closed.isDone()) {
        write("CLOSE");
      }
      boolean interrupted = Thread.interrupted();
      long deadline = System.nanoTime() + Math.min(replyTimeout.toNanos(), Long.MAX_VALUE / 4);
      try {
        while (!closed.isDone()) {
          try {
            closed.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
          } catch (InterruptedException _) {
            interrupted = true;
          } catch (ExecutionException | TimeoutException failure) {
            throw new SandboxEstablishmentException("macOS session monitor close refused", failure);
          }
        }
      } finally {
        if (interrupted) {
          Thread.currentThread()
              .interrupt();
        }
      }
      if (monitorFailure != null) {
        throw monitorFailure;
      }
      if (!cleanupAcknowledged) {
        throw new SandboxEstablishmentException("macOS session monitor ended without acknowledging process-group cleanup");
      }
    } finally {
      closeChannel();
    }
  }

  private void write(String line) {
    try {
      output.write((line + "\n")
          .getBytes(StandardCharsets.US_ASCII));
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("macOS session process-group control write refused", failure);
    }
  }

  private String awaitReply() {
    return awaitQueueReply(replies, replyTimeout);
  }

  private String[] awaitTerminalReply(long sequence) {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500);
    while (true) {
      String reply = awaitQueueReply(terminalReplies, Duration.ofNanos(Math.max(1, deadline - System.nanoTime())));
      if (reply.equals("EOF")) {
        throw new SandboxEstablishmentException("Embedded terminal monitor ended");
      }
      String[] fields = reply.split(" ", 3);
      if (fields.length != 3) {
        throw new SandboxEstablishmentException("Malformed embedded terminal reply");
      }
      if (fields[1].equals(Long.toString(sequence))) {
        return fields;
      }
      if (System.nanoTime() >= deadline) {
        throw new SandboxEstablishmentException("Embedded terminal control timed out");
      }
    }
  }

  private String awaitQueueReply(LinkedBlockingQueue<String> queue, Duration timeout) {
    boolean interrupted = Thread.interrupted();
    long deadline = System.nanoTime() + Math.min(timeout.toNanos(), Long.MAX_VALUE / 4);
    try {
      while (true) {
        try {
          String reply = queue.poll(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
          if (reply == null) {
            throw new SandboxEstablishmentException("macOS session process-group control timed out");
          }
          return reply;
        } catch (InterruptedException _) {
          interrupted = true;
        }
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private void readState() {
    try {
      FileInputStream source = new FileInputStream(input.getFD());
      StringBuilder line = new StringBuilder();
      byte[] buffer = new byte[4096];
      while (!readingStopped && !closed.isDone()) {
        int count = source.read(buffer);
        if (count < 0) {
          break;
        }
        byte[] bytes = java.util.Arrays.copyOf(buffer, count);
        for (byte value : bytes) {
          char character = (char) (value & 255);
          if (character == '\n') {
            receive(line.toString());
            line.setLength(0);
            continue;
          }
          line.append(character);
          if (line.length() > 8192) {
            throw new IOException("Monitor state exceeds line limit");
          }
        }
      }
      IOException failure = new IOException("Interpreter closed before exec handover or payload exit report");
      connected.completeExceptionally(failure);
      ready.completeExceptionally(failure);
      if (!embedded) {
        exit.completeExceptionally(failure);
      }
    } catch (RuntimeException | IOException failure) {
      connected.completeExceptionally(failure);
      ready.completeExceptionally(failure);
      exit.completeExceptionally(failure);
    } finally {
      replies.offer("EOF");
      terminalReplies.offer("EOF");
      closed.complete(null);
    }
  }

  private void receive(String line) {
    if (line.startsWith("TSTATE ") || line.startsWith("TRESUME ") || line.startsWith("TERROR ")) {
      terminalReplies.offer(line);
    } else if (line.equals("CONNECTED")) {
      connected.complete(null);
    } else if (line.startsWith("BORN ")) {
      enroll(line);
    } else if (line.startsWith("READY ")) {
      acknowledgeReady(line);
    } else if (line.startsWith("EXIT ")) {
      exit.complete(Integer.parseInt(line.substring(5)));
    } else if (line.startsWith("NOTICE ")) {
      notice(decoded(line.substring(7)));
    } else if (line.startsWith("ERROR ")) {
      monitorFailure = refusal(line);
      connected.completeExceptionally(monitorFailure);
      ready.completeExceptionally(monitorFailure);
      replies.offer(line);
    } else if (line.equals("CLOSED")) {
      cleanupAcknowledged = true;
      closed.complete(null);
    } else if (line.equals("EOF")) {
      SandboxEstablishmentException failure = new SandboxEstablishmentException("macOS session monitor ended unexpectedly");
      connected.completeExceptionally(failure);
      ready.completeExceptionally(failure);
      exit.completeExceptionally(failure);
      closed.complete(null);
    } else {
      replies.offer(line);
    }
  }

  private void enroll(String line) {
    long born = Long.parseLong(line.substring(5));
    if (born <= 0 || enrolledPid != 0) {
      throw new SandboxEstablishmentException("Invalid macOS root enrollment frame");
    }
    enrollRoot.accept(born);
    enrolledPid = born;
    write("ENROLLED");
  }

  private void acknowledgeReady(String line) {
    String[] state = line.split(" ");
    pid = Long.parseLong(state[1]);
    if (pid != enrolledPid) {
      throw new SandboxEstablishmentException("macOS root did not match its enrollment");
    }
    embedded = state[2].equals("EMBEDDED");
    helpers = captureHelpers(state);
    ready.complete(line);
  }

  private static java.util.List<MacOsProcessIdentity> captureHelpers(String[] state) {
    java.util.List<MacOsProcessIdentity> observed = new java.util.ArrayList<>();
    for (int index = 3; index < state.length; index++) {
      long helper = Long.parseLong(state[index]);
      if (helper != 0) {
        observed.add(MacOsProcessIdentity.capture(helper));
      }
    }
    return java.util.List.copyOf(observed);
  }

  private static SandboxEstablishmentException refusal(String line) {
    return new SandboxEstablishmentException("macOS session process-group step refused: " + decoded(line.substring(6)));
  }

  private static String decoded(String hex) {
    return new String(HexFormat.of()
        .parseHex(hex), StandardCharsets.UTF_8)
        .strip();
  }

  private void notice(String text) {
    notices.accept("macOS session monitor: " + text);
  }

  private void notifyMonitorExit() {
    if (pipesClosed.get()) {
      return;
    }
    try {
      input.write("EOF\n".getBytes(StandardCharsets.US_ASCII));
    } catch (IOException failure) {
      connected.completeExceptionally(failure);
      ready.completeExceptionally(failure);
      exit.completeExceptionally(failure);
      closed.complete(null);
    }
  }

  private void closeChannel() {
    if (!pipesClosed.compareAndSet(false, true)) {
      return;
    }
    readingStopped = true;
    if (shutdownHook != null) {
      try {
        Runtime.getRuntime()
            .removeShutdownHook(shutdownHook);
      } catch (IllegalStateException ignored) {
        shutdownHook = null;
      }
    }
    ResourceCleanup.runAll(this::wakeReader, () -> closePipe(input), () -> closePipe(output));
  }

  private void wakeReader() {
    try {
      input.write('\n');
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("macOS session control wakeup refused", failure);
    }
  }

  private static void closePipe(RandomAccessFile pipe) {
    try {
      pipe.close();
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("macOS session control close refused", failure);
    }
  }
}
