package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import dev.marcinromanowski.warden.kernelguard.KernelTools;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.ProcessBuilder.Redirect;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

final class TestProcesses {

  private static final Duration COMMAND_TIMEOUT = Duration.ofSeconds(10);
  private static final Pattern LAMBDA = Pattern.compile("^lambda\\$(.+)\\$\\d+$");
  private static final String PERL = "/usr/bin/perl";
  private static final String EXEC_REACHED = "exec\n";
  private static final Charset ENVIRONMENT_ENCODING = Charset.forName(System.getProperty("sun.jnu.encoding"));
  private static final String OWN_PROCESS_GROUP =
      """
      use Errno qw(EACCES ELOOP ENAMETOOLONG ENODEV ENOENT ENOTDIR ESTALE ETIMEDOUT);
      use POSIX qw(PATH_MAX);
      setpgrp(0, 0);
      open(my $status, '>&', \\*STDERR) or exit 126;
      sub refuse { syswrite($status, "refused: $_[0]\\n"); exit 126; }
      my ($input, $search, $parentPath, $program) = splice(@ARGV, 0, 4);
      my $length = '';
      while ($length !~ /\\n\\z/) {
        sysread(STDIN, my $byte, 1) or refuse("could not read the environment: its length ended early");
        $length .= $byte;
      }
      $length =~ /\\A[0-9]+\\n\\z/ or refuse("could not read the environment: its length is not a number");
      my $block = '';
      while (length($block) < $length) {
        sysread(STDIN, $block, $length - length($block), length($block))
            or refuse("could not read the environment: it ended early");
      }
      for my $assignment (split(/\\0/, $block)) {
        my ($name, $value) = split(/=/, $assignment, 2);
        $ENV{$name} = $value;
      }
      $input eq '-' or open(STDIN, '<', $input) or refuse("could not open its input $input: $!");
      open(STDERR, '>&', \\*STDOUT) or refuse("could not merge standard error: $!");
      syswrite($status, "exec\\n");
      my %continues = map { $_ => 1 } (EACCES, ENOENT, ENOTDIR, ELOOP, ESTALE, ENODEV, ETIMEDOUT);
      if ($search eq 'environ' || $program =~ m{/}) {
        exec { $program } @ARGV;
      } elsif ($program eq '') {
        $! = ENOENT;
      } else {
        SEARCH: {
          my $sticky = 0;
          for my $dir (length($parentPath) ? map { length($_) ? $_ : '.' } split(/:/, $parentPath, -1) : ('.')) {
            if (length($program) + length($dir) + 2 >= PATH_MAX) {
              $! = ENAMETOOLONG;
              next;
            }
            my $expanded = $dir =~ m{/\\z} ? $dir . $program : $dir . '/' . $program;
            exec { $expanded } @ARGV;
            $sticky = EACCES if $! == EACCES;
            $continues{$! + 0} or last SEARCH;
          }
          $! = $sticky if $sticky;
        }
      }
      syswrite($status, ($! + 0) . " ($!)\\n");
      exit 127;
      """;
  private static final Duration EXEC_WAIT = Duration.ofSeconds(10);
  private static final String DEFAULT_SEARCH_PATH = ":/bin:/usr/bin";
  static final Executor OUTPUT_READER = reader -> Thread.ofPlatform()
      .daemon()
      .start(reader);
  private static final AtomicLong STARTS = new AtomicLong();
  private static final ConcurrentSkipListMap<Long, Process> STARTED = new ConcurrentSkipListMap<>();
  private static final ConcurrentSkipListMap<Long, Instant> STARTED_AT = new ConcurrentSkipListMap<>();

  private TestProcesses() {
  }

  static SandboxExecResult run(List<String> command) throws IOException {
    return run(command, "");
  }

  static SandboxExecResult run(List<String> command, String standardInput) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(COMMAND_TIMEOUT);
    Path input = Files.createFile(inputFile(UUID.randomUUID()), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(
        "rw-------")));
    try {
      Files.writeString(input, standardInput);
      Process process = startInOwnProcessGroup(command, new ProcessBuilder(), Optional.of(input.toAbsolutePath()), false);
      return completed(process, TestProcessOutput.of(process), deadline, command);
    } finally {
      Files.deleteIfExists(input);
    }
  }

  static Path inputFile(UUID name) {
    return Path.of(System.getProperty("java.io.tmpdir"))
        .toAbsolutePath()
        .resolve("warden-test-input-" + name + ".txt");
  }

  static SandboxExecResult completed(Process process, Duration limit, List<String> command) {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    return completed(process, TestProcessOutput.of(process), deadline, command);
  }

  private static SandboxExecResult completed(
      Process process,
      TestProcessOutput output,
      MonotonicDeadline deadline,
      List<String> command
  ) {
    boolean exited = exitsBy(process, deadline);
    if (exited) {
      killGroupOf(process);
    }
    Optional<String> read = exited ? readBy(output.whole(), deadline) : Optional.empty();
    if (read.isEmpty()) {
      killProcessGroup(process);
    }
    assertThat(read.isPresent() ? Optional.<List<String>>empty()
        : Optional.of(Stream.concat(command.stream(), Stream.of("printed before its bound: "
            + output.readSoFar()))
            .toList()))
        .isEmpty();
    return new SandboxExecResult(process.exitValue(), read.orElseThrow());
  }

  static int awaitExit(Process process, Duration limit, List<String> command) {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    boolean finished = exitsBy(process, deadline);
    if (!finished) {
      killProcessGroup(process);
    }
    assertThat(finished ? Optional.<List<String>>empty() : Optional.of(command))
        .isEmpty();
    return process.exitValue();
  }

  private static Optional<String> readBy(CompletableFuture<String> output, MonotonicDeadline deadline) {
    try {
      return Optional.of(output.get(remaining(deadline), TimeUnit.MILLISECONDS));
    } catch (TimeoutException _) {
      return Optional.empty();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      return Optional.empty();
    } catch (ExecutionException failed) {
      throw new UncheckedIOException(new IOException(failed.getCause()));
    }
  }

  private static boolean exitsBy(Process process, MonotonicDeadline deadline) {
    try {
      return process.waitFor(remaining(deadline), TimeUnit.MILLISECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }

  private static long remaining(MonotonicDeadline deadline) {
    return deadline.remaining()
        .toMillis();
  }

  static long startCount() {
    return STARTS.get();
  }

  static List<Process> startedSince(long count) {
    return List.copyOf(STARTED.tailMap(count)
        .values());
  }

  static Optional<Instant> earliestStartSince(long count) {
    return STARTED_AT.tailMap(count)
        .values()
        .stream()
        .min(Instant::compareTo);
  }

  private static Process recorded(Process process) {
    long index = STARTS.getAndIncrement();
    STARTED.put(index, process);
    process.toHandle()
        .info()
        .startInstant()
        .ifPresent(started -> STARTED_AT.put(index, started));
    return process;
  }

  static void killProcessGroup(Process process) {
    if (holdsItsOwnPid(process)) {
      process.descendants()
          .forEach(ProcessHandle::destroyForcibly);
    }
    killGroupOf(process);
    process.destroyForcibly();
  }

  private static boolean holdsItsOwnPid(Process process) {
    return process.isAlive() || ProcessHandle.of(process.pid())
        .isEmpty();
  }

  static void killGroupOf(Process process) {
    if (!holdsItsOwnPid(process)) {
      return;
    }
    try {
      Process kill = new ProcessBuilder("/bin/kill", "-KILL", "--", "-" + process.pid())
          .redirectErrorStream(true)
          .redirectOutput(Redirect.DISCARD)
          .start();
      kill.waitFor(5, TimeUnit.SECONDS);
    } catch (IOException _) {
      process.destroyForcibly();
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static Process startInOwnProcessGroup(
      List<String> command,
      ProcessBuilder builder,
      Optional<Path> input,
      boolean environmentHanded
  ) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelToolStarts());
    if (command.isEmpty()) {
      return builder.command(command)
          .start();
    }
    if (command.stream()
        .anyMatch(argument -> argument.indexOf('\0') >= 0)) {
      throw new IOException("invalid null character in command");
    }
    final String cannotRun = cannotRun(command.getFirst(), builder.directory());
    byte[] environment = environmentOf(builder.environment());
    builder.environment()
        .clear();
    String handedInput = input.map(Path::toString)
        .orElse("-");
    String search = environmentHanded ? "parentPathv" : "environ";
    String parentPath = Optional.ofNullable(System.getenv("PATH"))
        .orElse(DEFAULT_SEARCH_PATH);
    List<String> wrapped = new ArrayList<>(List.of(PERL, "-e", OWN_PROCESS_GROUP, handedInput, search, parentPath,
        command.getFirst()));
    wrapped.addAll(command);
    Process process;
    try {
      process = builder.command(wrapped)
          .redirectInput(Redirect.PIPE)
          .redirectErrorStream(false)
          .start();
    } catch (IOException refused) {
      throw new IOException(refused.getMessage()
          .replaceFirst(Pattern.quote("\"" + PERL + "\""), Matcher.quoteReplacement("\"" + command.getFirst() + "\"")),
          refused);
    }
    CompletableFuture.runAsync(() -> handOver(process, environment, input.isPresent()), OUTPUT_READER);
    awaitExec(process, cannotRun);
    return recorded(process);
  }

  private static byte[] environmentOf(Map<String, String> environment) {
    ByteArrayOutputStream assignments = new ByteArrayOutputStream();
    for (Map.Entry<String, String> variable : environment.entrySet()) {
      String assignment = variable.getKey() + "=" + variable.getValue();
      assignments.writeBytes(assignment.getBytes(ENVIRONMENT_ENCODING));
      assignments.write(0);
    }
    byte[] block = assignments.toByteArray();
    ByteArrayOutputStream framed = new ByteArrayOutputStream();
    String length = block.length + "\n";
    framed.writeBytes(length.getBytes(StandardCharsets.US_ASCII));
    framed.writeBytes(block);
    return framed.toByteArray();
  }

  private static void handOver(Process process, byte[] environment, boolean closeAfter) {
    try {
      OutputStream perl = process.getOutputStream();
      perl.write(environment);
      perl.flush();
      if (closeAfter) {
        perl.close();
      }
    } catch (IOException _) {
      return;
    }
  }

  private static String cannotRun(String executable, File directory) {
    return "Cannot run program \"" + executable + "\"" + Optional.ofNullable(directory)
        .map(inDirectory -> " (in directory \"" + inDirectory + "\")")
        .orElse("");
  }

  private static void awaitExec(Process process, String cannotRun) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(EXEC_WAIT);
    Optional<String> status = uninterruptiblyBy(CompletableFuture.supplyAsync(() -> drain(process.getErrorStream()),
        OUTPUT_READER), deadline);
    if (status.isEmpty()) {
      killProcessGroup(process);
      throw new IOException(cannotRun + ": the process group wrapper reported no exec within " + EXEC_WAIT);
    }
    String report = status.get();
    if (report.isEmpty()) {
      throw new IOException(cannotRun + ": the process group wrapper ended before it reported the exec, so no errno came back");
    }
    if (report.startsWith(EXEC_REACHED) && !report.equals(EXEC_REACHED)) {
      throw new IOException(cannotRun + ": Exec failed, error: " + report.substring(EXEC_REACHED.length())
          .strip() + " ");
    }
    if (!report.startsWith(EXEC_REACHED)) {
      throw new IOException(cannotRun + ": the process group wrapper " + report.replaceFirst("^refused: ", "")
          .strip());
    }
  }

  private static Optional<String> uninterruptiblyBy(CompletableFuture<String> status, MonotonicDeadline deadline) {
    boolean interrupted = false;
    try {
      while (true) {
        try {
          return Optional.of(status.get(remaining(deadline), TimeUnit.MILLISECONDS));
        } catch (InterruptedException _) {
          interrupted = true;
        } catch (TimeoutException _) {
          return Optional.empty();
        } catch (ExecutionException failed) {
          throw new UncheckedIOException(new IOException(failed.getCause()));
        }
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static String drain(InputStream stream) {
    try (stream) {
      return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  static Process start(List<String> command) throws IOException {
    return start(command, Redirect.PIPE);
  }

  static Process start(List<String> command, File standardInput) throws IOException {
    return start(command, Redirect.from(standardInput));
  }

  static Process start(List<String> command, Path workingDirectory, Map<String, String> environment)
      throws IOException {
    ProcessBuilder builder = new ProcessBuilder()
        .directory(workingDirectory.toFile());
    builder.environment()
        .putAll(environment);
    return startInOwnProcessGroup(command, builder, Optional.empty(), true);
  }

  private static Process start(List<String> command, Redirect standardInput) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelToolStarts());
    return recorded(new ProcessBuilder(command)
        .redirectErrorStream(true)
        .redirectInput(standardInput)
        .start());
  }

  static Process startWithoutTheWrapper(List<String> command) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelToolStarts());
    return recorded(new ProcessBuilder(command)
        .redirectErrorStream(true)
        .start());
  }

  static Process startWithoutTheWrapper(List<String> command, Path workingDirectory, Map<String, String> environment)
      throws IOException {
    return startWithoutTheWrapper(command, workingDirectory, System.getenv()
        .keySet(), environment);
  }

  static Process startWithoutTheWrapper(List<String> command, Path workingDirectory, Set<String> inherited,
      Map<String, String> environment) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelToolStarts());
    ProcessBuilder builder = new ProcessBuilder(command)
        .directory(workingDirectory.toFile())
        .redirectErrorStream(true);
    builder.environment()
        .keySet()
        .retainAll(inherited);
    builder.environment()
        .putAll(environment);
    return recorded(builder.start());
  }

  static Process startWritingTo(List<String> command, File log) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelWork());
    return new ProcessBuilder(command)
        .redirectErrorStream(true)
        .redirectOutput(log)
        .start();
  }

  static ProcessBuilder builder(List<String> command) {
    return new ProcessBuilder(command);
  }

  static Process startBuilder(ProcessBuilder builder) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(builder.command(), KernelEnvironment.permitsKernelWork());
    return builder.start();
  }

  static Process startLogging(List<String> command, Path output) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelWork());
    return new ProcessBuilder(command)
        .redirectErrorStream(true)
        .redirectOutput(output.toFile())
        .start();
  }

  static void refuseKernelToolsOutsideKernelEnvironment(List<String> command, boolean permitted) {
    if (permitted) {
      return;
    }
    Optional<String> tool = command.stream()
        .map(KernelTools::namedIn)
        .flatMap(Optional::stream)
        .findFirst();
    if (tool.isPresent()) {
      throw new IllegalStateException("TestProcesses refuses " + tool.get() + " started from " + startSite() + ": "
          + KernelTools.NAMES + " start only in an enforcement gate, in a provisioned guest or on a GitHub-hosted runner");
    }
  }

  private static String startSite() {
    return StackWalker.getInstance()
        .walk(frames -> frames.filter(frame -> !frame.getClassName()
                .equals(TestProcesses.class.getName()))
            .findFirst()
            .map(frame -> frame.getClassName()
                .substring(frame.getClassName()
                    .lastIndexOf('.') + 1) + "." + LAMBDA.matcher(frame.getMethodName())
                .replaceAll("$1"))
            .orElse("an unknown caller"));
  }

}
