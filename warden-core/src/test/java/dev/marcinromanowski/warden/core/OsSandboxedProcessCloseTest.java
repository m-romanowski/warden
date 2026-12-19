package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessCloseTest {

  @Test
  void explicitForceReachesTheGroupAndStillForcesHandlesWhenThatSignalFails(@TempDir Path temporary) throws IOException {
    StubProcess payload = new StubProcess();
    StubProcessHandle child = new StubProcessHandle();
    child.alive = true;
    payload.handle.descendants.add(child);
    List<String> signals = new java.util.ArrayList<>();
    SandboxEstablishmentException refused = new SandboxEstablishmentException("group refused");
    MacOsSessionProcess grouped = new MacOsSessionProcess(payload, signal -> {
      signals.add(signal);
      throw refused;
    });
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    try (OsSandboxedProcess process = SessionSocketTestSupport.sandboxed(grouped, proxy, profile, directory, SandboxTimeouts.defaults())) {
      assertThat(catchThrowable(process::destroyForcibly))
          .isSameAs(refused);
      assertThat(signals)
          .containsExactly("-KILL");
      assertThat(payload.forced)
          .isEqualTo(1);
      assertThat(child.forced)
          .isEqualTo(1);
      assertThat(payload.isAlive())
          .isFalse();
      assertThat(child.isAlive())
          .isFalse();
    }
  }

  @Test
  void closeDiscoversTheDescendantAddedByThePayloadAfterTheFirstSignal(@TempDir Path temporary) throws IOException {
    StubProcess process = new StubProcess();
    process.ignoresSigterm = true;
    StubProcessHandle late = new StubProcessHandle();
    late.alive = true;
    process.onDestroy = () -> process.handle.descendants.add(late);
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    OsSandboxedProcess sandboxed = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(2)));

    sandboxed.close();

    assertThat(late.forced)
        .isEqualTo(1);
    assertThat(late.isAlive())
        .isFalse();
    assertThat(process.isAlive())
        .isFalse();
  }

  @Test
  void everyObservedDescendantGetsItsGraceEvenWhenTheFirstHasAlreadyExited(@TempDir Path temporary) throws IOException {
    final StubProcess process = new StubProcess();
    final StubProcessHandle exited = new StubProcessHandle();
    StubProcessHandle finishing = new StubProcessHandle();
    finishing.alive = true;
    finishing.pollsBeforeExit = 20;
    finishing.forbidOnExit = true;
    process.handle.descendants.addAll(List.of(exited, finishing));
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    OsSandboxedProcess sandboxed = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofSeconds(60)));

    sandboxed.close();

    assertThat(finishing.isAlive())
        .isFalse();
    assertThat(finishing.forced)
        .isZero();
    assertThat(finishing.graceful)
        .isEqualTo(1);
  }

  @Test
  void theProxyClosesBeforeTheSocketDirectoryIsRemoved(@TempDir Path temporary) throws IOException {
    final StubProcess process = new StubProcess();
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    List<String> stopped = new java.util.ArrayList<>();
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), message -> {
      if (message.startsWith("proxy stopped")) {
        assertThat(directory.path())
            .exists();
        stopped.add(message);
      }
    });
    OsSandboxedProcess sandboxed = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults());

    sandboxed.close();

    assertThat(stopped)
        .hasSize(1);
    assertThat(directory.path())
        .doesNotExist();
  }

  @Test
  void anInterruptedCloseReleasesTheProxyAndDirectoryAndRestoresItsFlag(@TempDir Path temporary) throws IOException {
    final StubProcess process = new StubProcess();
    process.ignoresSigterm = true;
    StubProcessHandle descendant = new StubProcessHandle();
    descendant.alive = true;
    process.handle.descendants.add(descendant);
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), message -> {
      if (message.startsWith("proxy stopped")) {
        assertThat(Thread.currentThread()
            .isInterrupted())
            .isFalse();
      }
    });
    OsSandboxedProcess sandboxed = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(2)));
    try {
      Thread.currentThread()
          .interrupt();
      sandboxed.close();

      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
      assertThat(descendant.isAlive())
          .isFalse();
      assertThat(process.isAlive())
          .isFalse();
      assertThat(profile)
          .doesNotExist();
      assertThat(directory.path())
          .doesNotExist();
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void closeKeepsTheCapturedDescendantAfterThePayloadExitsAndForcesItBeforeRemovingFiles(@TempDir Path temporary)
      throws IOException {
    final StubProcess process = new StubProcess();
    StubProcessHandle descendant = new StubProcessHandle();
    descendant.alive = true;
    process.handle.descendants.add(descendant);
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    OsSandboxedProcess sandboxed = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(1)));

    sandboxed.close();

    assertThat(descendant.graceful)
        .isEqualTo(1);
    assertThat(descendant.forced)
        .isEqualTo(1);
    assertThat(descendant.isAlive())
        .isFalse();
    assertThat(profile)
        .doesNotExist();
    assertThat(directory.path())
        .doesNotExist();
  }

  @Test
  void closeWaitsAfterForcedTerminationAndRemovesTheProfileAndDirectory(@TempDir Path temporary) throws IOException {
    final StubProcess process = new StubProcess();
    process.ignoresSigterm = true;
    Duration timeout = Duration.ofMillis(19);
    Path profile = Files.createFile(temporary.resolve("profile.sb"));
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    SandboxProxyServer proxy = SessionSocketTestSupport.proxy(temporary.toString(), _ -> {});
    OsSandboxedProcess sandboxed = SessionSocketTestSupport.sandboxed(process, proxy, profile, directory, SandboxTimeouts.defaults()
            .withGracefulShutdown(timeout));

    sandboxed.close();
    sandboxed.close();

    assertThat(process.graceful)
        .isEqualTo(1);
    assertThat(process.forced)
        .isEqualTo(1);
    assertThat(process.isAlive())
        .isFalse();
    assertThat(profile)
        .doesNotExist();
    assertThat(directory.path())
        .doesNotExist();
  }

}
