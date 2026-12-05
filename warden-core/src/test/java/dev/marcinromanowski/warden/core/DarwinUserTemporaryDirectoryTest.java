package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DarwinUserTemporaryDirectoryTest {

  private static final Duration LIMIT = Duration.ofSeconds(10);

  @TempDir
  private Path scratchParameter;

  @Test
  void answerIsAskedOnceForEachGetconfAndAgainForAnotherOne() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path asked = scratch.resolve("asked");
    Path first = getconf(scratch, "first", "echo x >> '" + asked + "'; echo /answer/first/T/");
    Path second = getconf(scratch, "second", "echo x >> '" + asked + "'; echo /answer/second/T/");

    List<Path> answers = List.of(asked(first, LIMIT), asked(first, LIMIT),
        asked(second, LIMIT));

    assertThat(answers)
        .containsExactly(Path.of("/answer/first/T"), Path.of("/answer/first/T"), Path.of("/answer/second/T"));
    assertThat(Files.readAllLines(asked))
        .hasSize(2);
  }

  @Test
  void getconfExitingNonZeroIsRefusedNamingItsExitWhereZeroIsTaken() throws IOException {
    Path scratch = scratchParameter.toRealPath();

    Path failing = getconf(scratch, "failing", "echo /answer/T; exit 3");

    Throwable refused = catchThrowable(() -> asked(failing, LIMIT));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("[" + failing + ", DARWIN_USER_TEMP_DIR] exited 3 and printed \"/answer/T\". Nothing was started");
    assertThat(asked(getconf(scratch, "passing", "echo /answer/T; exit 0"), LIMIT))
        .isEqualTo(Path.of("/answer/T"));
  }

  @Test
  void relativeAnswerIsRefusedWhereAbsoluteOneIsTaken() throws IOException {
    Path scratch = scratchParameter.toRealPath();

    Path relative = getconf(scratch, "relative", "echo answer/T");

    Throwable refused = catchThrowable(() -> asked(relative, LIMIT));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("[" + relative + ", DARWIN_USER_TEMP_DIR] printed \"answer/T\", which names no absolute directory. Nothing was"
            + " started");
    assertThat(asked(getconf(scratch, "absolute", "echo /answer/T"), LIMIT))
        .isEqualTo(Path.of("/answer/T"));
  }

  @Test
  void getconfThatDoesNotAnswerWithinTheLimitIsRefusedAtTheLimitWhereQuickOneIsTaken() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path slow = getconf(scratch, "slow", "exec /bin/sleep 30");
    long start = System.nanoTime();

    Throwable refused = catchThrowable(() -> asked(slow, Duration.ofMillis(300)));
    Duration took = Duration.ofNanos(System.nanoTime() - start);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("[" + slow + ", DARWIN_USER_TEMP_DIR] did not answer within PT0.3S, so warden learns no DARWIN_USER_TEMP_DIR."
            + " Nothing was started");
    assertThat(took)
        .isLessThan(Duration.ofSeconds(10));
    assertThat(asked(getconf(scratch, "quick", "/bin/sleep 0.1; echo /answer/T"), Duration.ofSeconds(10)))
        .isEqualTo(Path.of("/answer/T"));
  }

  @Test
  void getconfThatFailedIsAskedAgainAtTheNextCallAndItsAnswerIsThenKept() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path asked = scratch.resolve("asked");
    Path failingOnce = getconf(scratch, "failing-once", "echo x >> '" + asked + "'; test -s '" + asked + ".failed' || { echo x > '" + asked
        + ".failed'; exit 1; }; echo /answer/T");

    Throwable refused = catchThrowable(() -> asked(failingOnce, LIMIT));
    List<Path> answers = List.of(asked(failingOnce, LIMIT), asked(failingOnce, LIMIT));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("exited 1");
    assertThat(answers)
        .containsOnly(Path.of("/answer/T"));
    assertThat(Files.readAllLines(asked))
        .hasSize(2);
  }

  @Test
  void threadInterruptedBeforeTheAskGetsTheAnswerAndKeepsItsInterrupt() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path interrupted = getconf(scratch, "interrupted", "/bin/sleep 0.3; echo /answer/T");
    final Path plain = getconf(scratch, "plain", "/bin/sleep 0.3; echo /answer/T");

    Thread.currentThread()
        .interrupt();
    Path answer;
    boolean keptInterrupt;
    try {
      answer = asked(interrupted, LIMIT);
    } finally {
      keptInterrupt = Thread.interrupted();
    }

    assertThat(answer)
        .isEqualTo(Path.of("/answer/T"));
    assertThat(keptInterrupt)
        .isTrue();
    assertThat(asked(plain, LIMIT))
        .isEqualTo(Path.of("/answer/T"));
    assertThat(Thread.currentThread()
        .isInterrupted())
        .isFalse();
  }

  @Test
  void threadInterruptedWhileGetconfRunsGetsTheAnswerAndKeepsItsInterrupt() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path started = scratch.resolve("started");
    Path getconf = getconf(scratch, "during", "echo x > '" + started + "'; /bin/sleep 1; echo /answer/T");
    Thread asking = Thread.currentThread();
    CompletableFuture<Void> interrupter = CompletableFuture.runAsync(() -> {
      long deadline = System.nanoTime() + LIMIT.toNanos();
      while (!Files.exists(started) && System.nanoTime() - deadline < 0) {
        Thread.onSpinWait();
      }
      asking.interrupt();
    });

    Path answer;
    boolean keptInterrupt;
    try {
      answer = asked(getconf, LIMIT);
    } finally {
      keptInterrupt = Thread.interrupted();
    }
    interrupter.get(LIMIT.toSeconds(), TimeUnit.SECONDS);

    assertThat(answer)
        .isEqualTo(Path.of("/answer/T"));
    assertThat(keptInterrupt)
        .isTrue();
  }

  private static Path asked(Path getconf, Duration limit) {
    return DarwinUserTemporaryDirectory.of(getconf, limit, command -> {
      try {
        return TestProcesses.start(command);
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
    });
  }

  private static Path getconf(Path scratch, String name, String body) throws IOException {
    Path script = scratch.resolve(name);
    Files.writeString(script, "#!/bin/sh\n" + body + "\n");
    Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwx------"));
    return script;
  }
}
