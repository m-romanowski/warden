package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@org.junit.jupiter.api.condition.EnabledOnOs(org.junit.jupiter.api.condition.OS.MAC)
class SessionSocketLaunchInterruptTest {

  @TempDir
  Path temporary;

  @AfterEach
  void clearTheFlag() {
    Thread.interrupted();
  }

  @ParameterizedTest
  @ValueSource(strings = {"during-profile-write", "during-check"})
  void anInterruptArrivingInsideTheLaunchRefusesKeepsTheFlagAndLeavesNothingBehind(String point) throws Exception {
    Path parent = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    final long proxyThreadsBefore = proxyThreads();
    long[] proxyThreadsDuring = new long[1];
    UnaryOperator<String> transform = profile -> {
      proxyThreadsDuring[0] = proxyThreads();
      if (point.equals("during-profile-write")) {
        Thread.currentThread()
            .interrupt();
      }
      return profile;
    };
    SeatbeltProfileCheck check = (profile, directory, timeout) -> {
      StubProcess process = new StubProcess();
      process.interruptNext = point.equals("during-check") || Thread.currentThread()
          .isInterrupted();
      SeatbeltProfileValidator.verify(profile, directory, timeout, (_, _) -> process);
    };
    List<Integer> ports = new java.util.ArrayList<>();
    java.util.function.Consumer<String> diagnostics = message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(diagnostics, parent, transform, check,
        (_, _, _, _, enroll) -> new StubProcess(), new StubDirectoryAcl());

    Throwable[] refusal = new Throwable[1];
    assertThatThrownBy(() -> {
      try {
        launcher.launch(SandboxLaunchRequest.command("/usr/bin/true")
            .sandboxRoot(temporary)
            .workingDirectory(temporary.toFile())
            .logFile(temporary.resolve("launch.log")
                .toFile())
            .build());
      } catch (Throwable thrown) {
        refusal[0] = thrown;
        throw thrown;
      }
    })
        .isInstanceOf(SandboxEstablishmentException.class);
    boolean flag = Thread.interrupted();
    Thread.sleep(300);
    long proxyThreadsAfter = proxyThreads();
    String listening;
    try (java.net.Socket probe = new java.net.Socket()) {
      probe.connect(new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), ports.getFirst()), 500);
      listening = "connected";
    } catch (IOException refused) {
      listening = refused.getClass()
          .getSimpleName();
    }
    System.out.println("INTERRUPT " + point + " flag=" + flag + " refusal=" + refusal[0].getMessage() + " suppressed="
        + Stream.of(refusal[0].getSuppressed())
        .map(Throwable::getMessage)
        .toList() + " proxyThreads before=" + proxyThreadsBefore + " during=" + proxyThreadsDuring[0] + " after=" + proxyThreadsAfter
        + " port=" + listening + " P="
        + children(parent.resolve(LauncherSessionDirectory.NAME)));

    assertThat(TestSessionRoots.entries(parent.resolve(LauncherSessionDirectory.NAME)))
        .containsExactly(TestSessionRoots.ROOT_LOCK);
    assertThat(refusal[0].getSuppressed())
        .isEmpty();
    assertThat(flag)
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"after-check", "after-payload-start"})
  void anObservedInterruptBeforeHandoverRefusesAndKillsAnyPayloadAlreadyStarted(String point) throws Exception {
    Path parent = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    StubProcess payload = new StubProcess();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity(),
        (_, _, _) -> {
          if (point.equals("after-check")) {
            Thread.currentThread()
                .interrupt();
          }
        },
        (_, _, _, _, enroll) -> {
          Thread.currentThread()
              .interrupt();
          return payload;
        }, new StubDirectoryAcl());
    try {
      assertThatThrownBy(() -> launcher.launch(SandboxLaunchRequest.command("/usr/bin/true")
          .sandboxRoot(temporary)
              .logFile(temporary.resolve("log")
              .toFile())
              .build()))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("interrupted");
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
      assertThat(payload.graceful)
          .isEqualTo(point.equals("after-check") ? 0 : 1);
      assertThat(TestSessionRoots.entries(parent.resolve(LauncherSessionDirectory.NAME)))
          .containsExactly(TestSessionRoots.ROOT_LOCK);
    } finally {
      Thread.interrupted();
    }
  }

  private static long proxyThreads() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(thread -> thread.getName()
            .startsWith("qtp"))
        .count();
  }

  private static List<Path> children(Path parent) throws IOException {
    try (Stream<Path> children = Files.list(parent)) {
      return children.toList();
    }
  }
}
