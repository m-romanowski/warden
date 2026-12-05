package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

record ProcessInfoTarget(Process process, String ready) implements AutoCloseable {

  private static final String READY = "READY|";
  private static final Duration READY_WAIT = Duration.ofSeconds(10);

  static ProcessInfoTarget started(Path directory, List<String> command) throws IOException {
    Process process = TestProcesses.start(withDecoyVariable(command), directory, Map.of());
    try {
      String line = firstLineOf(process)
          .orTimeout(READY_WAIT.toMillis(), TimeUnit.MILLISECONDS)
          .join();

      assertThat(line)
          .startsWith(READY);
      return new ProcessInfoTarget(process, line);
    } catch (RuntimeException | Error failed) {
      TestProcesses.killProcessGroup(process);
      throw failed;
    }
  }

  private static CompletableFuture<String> firstLineOf(Process process) {
    CompletableFuture<String> line = new CompletableFuture<>();
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          try {
            BufferedReader lines = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            line.complete(lines.readLine());
          } catch (IOException unreadable) {
            line.completeExceptionally(unreadable);
          }
        });
    return line;
  }

  static List<String> withDecoyVariable(List<String> command) {
    List<String> wrapped = new ArrayList<>(List.of("/usr/bin/env", "-i", ProcessInfoProbe.DECOY_VARIABLE));
    wrapped.addAll(command);
    return wrapped;
  }

  static String readyLineIn(Path log) throws IOException {
    Instant deadline = Instant.now()
        .plus(READY_WAIT);
    Optional<String> ready = Optional.empty();
    while (ready.isEmpty() && Instant.now()
        .isBefore(deadline)) {
      ServiceRoutes.sleep(Duration.ofMillis(20));
      ready = Files.readAllLines(log)
          .stream()
          .filter(line -> line.startsWith(READY))
          .findFirst();
    }
    return ready.orElseThrow(() -> new IllegalStateException("the holder behind " + log + " printed no ready line"));
  }

  static String tokenOf(String ready) {
    String[] fields = ready.split("\\|", -1);
    return fields[1] + ":" + fields[2];
  }

  String token() {
    return tokenOf(ready);
  }

  @Override
  public void close() {
    TestProcesses.killProcessGroup(process);
  }
}
