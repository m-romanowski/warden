package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalInt;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsSessionRecordTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofSeconds(7))
      .withShutdownWait(Duration.ofSeconds(3));
  private static final MacOsPortKeeperRecord PORT_KEEPER = new MacOsPortKeeperRecord(4711, 501, 90_001, 3,
      UUID.fromString("0e1d2c3b-4a59-6877-8695-a4b3c2d1e0f9"));

  @TempDir
  private Path temporary;

  private SessionSocketDirectory directory;
  private MacOsSessionOwner owner;

  @BeforeEach
  void createTheSession() {
    directory = LauncherSessionDirectory.create(temporary, new StubDirectoryAcl());
    owner = MacOsSessionOwner.create(directory.path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
  }

  @AfterEach
  void releaseTheSession() {
    TestSessions.release(owner);
  }

  @Test
  void creationImageCarriesTheNonceTheReapAndTheHoldersOwnCloseBoundsWithPortsPendingAndNoPortKeeper() throws Exception {
    MacOsSessionMetadata written = onDisk();

    assertThat(written.version())
        .isEqualTo(2);
    assertThat(written.nonce())
        .hasValueSatisfying(nonce -> assertThat(nonce)
            .matches("[0-9a-f]{32}"));
    assertThat(written.bounds())
        .contains(new MacOsSessionBounds(Duration.ofSeconds(7), ControlPlanePortWait.gracefulClose(TIMEOUTS),
            Duration.ofSeconds(3)));
    assertThat(written.ports())
        .isEmpty();
    assertThat(written.portKeeper())
        .isEmpty();
    assertThat(lines())
        .contains("ports pending", "reap 7000", "bounds " + ControlPlanePortWait.gracefulClose(TIMEOUTS)
            .toMillis() + " 3000", "port-keeper -");
  }

  @Test
  void portsWithaControlPlanePortAreWrittenAsBothPorts() throws Exception {
    owner.withPorts(new MacOsSessionPorts(41_001, OptionalInt.of(41_002)));

    assertThat(lines())
        .contains("ports P 41001 L 41002");
    assertThat(onDisk().ports())
        .contains(new MacOsSessionPorts(41_001, OptionalInt.of(41_002)));
  }

  @Test
  void portsWithoutaControlPlanePortAreWrittenWithNone() throws Exception {
    owner.withPorts(new MacOsSessionPorts(41_001, OptionalInt.empty()));

    assertThat(lines())
        .contains("ports P 41001 L none");
    assertThat(onDisk().ports())
        .contains(new MacOsSessionPorts(41_001, OptionalInt.empty()));
  }

  @Test
  void secondPortsAndSecondPortKeeperAreRefusedAndLeaveTheRecordAsItWas() throws Exception {
    owner.withPorts(new MacOsSessionPorts(41_001, OptionalInt.empty()));
    owner.withPortKeeper(PORT_KEEPER);
    byte[] before = Files.readAllBytes(record());

    assertThatThrownBy(() -> owner.withPorts(new MacOsSessionPorts(41_003, OptionalInt.empty())))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageEndingWith("are already recorded");
    assertThatThrownBy(() -> owner.withPortKeeper(PORT_KEEPER))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageEndingWith("is already recorded");
    assertThat(Files.readAllBytes(record()))
        .isEqualTo(before);
  }

  @Test
  void everyEditKeepsTheNonceAndTheBoundsAndTheFixedLength() throws Exception {
    final MacOsSessionMetadata created = onDisk();

    owner.withPorts(new MacOsSessionPorts(41_001, OptionalInt.of(41_002)));
    owner.enroll(42);
    owner.withPortKeeper(PORT_KEEPER);
    MacOsSessionMetadata edited = onDisk();

    assertThat(edited.nonce())
        .isEqualTo(created.nonce());
    assertThat(edited.bounds())
        .isEqualTo(created.bounds());
    assertThat(edited.portKeeper())
        .contains(PORT_KEEPER);
    assertThat(edited.root())
        .isPresent();
    assertThat(Files.size(record()))
        .isEqualTo(MacOsSessionMetadata.RECORD_BYTES);
  }

  @Test
  void writersRacingThroughTheOwnerLeaveOneImageCarryingEveryEdit() throws Exception {
    CyclicBarrier start = new CyclicBarrier(3);
    CountDownLatch done = new CountDownLatch(3);
    List<Throwable> failures = new CopyOnWriteArrayList<>();
    List<Runnable> edits = List.of(() -> owner.withPorts(new MacOsSessionPorts(41_001, OptionalInt.of(41_002))),
        () -> owner.withPortKeeper(PORT_KEEPER), () -> owner.enroll(42));
    for (Runnable edit : edits) {
      Thread.ofPlatform()
          .start(() -> {
            try {
              start.await();
              edit.run();
            } catch (Throwable failure) {
              failures.add(failure);
            } finally {
              done.countDown();
            }
          });
    }
    done.await();

    MacOsSessionMetadata written = onDisk();
    assertThat(failures)
        .isEmpty();
    assertThat(written.ports())
        .contains(new MacOsSessionPorts(41_001, OptionalInt.of(41_002)));
    assertThat(written.portKeeper())
        .contains(PORT_KEEPER);
    assertThat(written.root())
        .isPresent();
    assertThat(written)
        .isEqualTo(owner.metadata());
  }

  @Test
  void versionOneRecordIsReadAsPortKeeperlessWithUnknownPorts() throws Exception {
    MacOsSessionMetadata current = owner.metadata();
    StringBuilder text = new StringBuilder("warden-seatbelt-session-v1\nactive\n-\n-\n");
    for (int index = 0; index < MacOsSessionSignature.BITS; index++) {
      text.append(current.signature()
              .answers()
              .get(index))
          .append(' ')
          .append(current.signature()
              .paths()
              .get(index)
              .getFileName())
          .append('\n');
    }

    MacOsSessionMetadata decoded = MacOsSessionMetadata.decode(directory.path(), text.toString()
        .getBytes(StandardCharsets.UTF_8), new StubDirectoryAcl());

    assertThat(decoded.version())
        .isEqualTo(1);
    assertThat(decoded.ports())
        .isEmpty();
    assertThat(decoded.portKeeper())
        .isEmpty();
    assertThat(decoded.nonce())
        .isEmpty();
    assertThat(decoded.profile())
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"ports P 041001 L none", "ports P 0 L none", "ports P 65536 L none", "ports P 41001 L 0",
      "ports P 41001", "ports  pending", "reap 07000", "port-keeper", "nonce 0123"})
  void lineOutsideItsStrictFormIsRefused(String malformed) throws Exception {
    String text = new String(owner.metadata()
        .image(), StandardCharsets.UTF_8);
    String key = malformed.substring(0, malformed.indexOf(' ') < 0 ? malformed.length() : malformed.indexOf(' '));
    String original = text.lines()
        .filter(line -> line.startsWith(key + " "))
        .findFirst()
        .orElseThrow();

    byte[] tampered = Arrays.copyOf(text.replace(original + "\n", malformed + "\n")
        .getBytes(StandardCharsets.UTF_8), MacOsSessionMetadata.RECORD_BYTES);

    assertThatThrownBy(() -> MacOsSessionMetadata.decode(directory.path(), tampered, new StubDirectoryAcl()))
        .isInstanceOf(SandboxEstablishmentException.class);
  }

  @Test
  void recordShorterThanItsFixedLengthIsRefused() {
    byte[] image = owner.metadata()
        .image();

    assertThatThrownBy(() -> MacOsSessionMetadata.decode(directory.path(), Arrays.copyOf(image, image.length - 1),
        new StubDirectoryAcl()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Invalid macOS session metadata size");
  }

  @Test
  void bytesAfterTheEndLineAreRefused() {
    byte[] image = owner.metadata()
        .image();
    image[image.length - 1] = 'x';

    assertThatThrownBy(() -> MacOsSessionMetadata.decode(directory.path(), image, new StubDirectoryAcl()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Invalid macOS session metadata padding");
  }

  @Test
  void recordWithoutItsEndLineIsRefused() {
    String text = new String(owner.metadata()
        .image(), StandardCharsets.UTF_8);
    byte[] unterminated = Arrays.copyOf(text.replace("\nend\n", "\n")
        .getBytes(StandardCharsets.UTF_8), MacOsSessionMetadata.RECORD_BYTES);

    assertThatThrownBy(() -> MacOsSessionMetadata.decode(directory.path(), unterminated, new StubDirectoryAcl()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Unterminated macOS session metadata");
  }

  private Path record() {
    return directory.path()
        .resolve(MacOsSessionMetadata.FILE_NAME);
  }

  private MacOsSessionMetadata onDisk() throws Exception {
    return MacOsSessionMetadata.decode(directory.path(), Files.readAllBytes(record()), new StubDirectoryAcl());
  }

  private List<String> lines() throws Exception {
    String text = new String(Files.readAllBytes(record()), StandardCharsets.UTF_8);
    return new ArrayList<>(text.lines()
        .toList());
  }
}
