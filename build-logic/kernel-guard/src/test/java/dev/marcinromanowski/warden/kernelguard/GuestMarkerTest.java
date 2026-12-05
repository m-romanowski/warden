package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GuestMarkerTest {

  @TempDir
  Path root;

  private Path marker;

  @BeforeEach
  void createEtc() throws IOException {
    marker = Files.createDirectories(root.resolve("etc"))
        .resolve("warden-guest");
  }

  @Test
  void readsNothingWhereNoMarkerExists() {
    assertThat(GuestMarker.readFrom(root)).isEmpty();
  }

  @Test
  void readsTheOwnerModeAndContentOfAMarker() throws IOException {
    Files.writeString(marker, KernelEnvironment.TOKEN);
    Files.setPosixFilePermissions(marker, PosixFilePermissions.fromString("rw-r-----"));
    int owner = (Integer) Files.getAttribute(marker, "unix:uid", LinkOption.NOFOLLOW_LINKS);

    assertThat(GuestMarker.readFrom(root)).contains(new GuestMarker(true, owner, 0100640, KernelEnvironment.TOKEN));
  }

  @Test
  void readsASymbolicLinkToAMarkerAsNoRegularFile() throws IOException {
    Path target = root.resolve("target");
    Files.writeString(target, KernelEnvironment.TOKEN);
    Files.createSymbolicLink(marker, target);

    assertThat(GuestMarker.readFrom(root)).hasValueSatisfying(read -> assertThat(read.regularFile()).isFalse());
  }

  @Test
  void readsADirectoryAsNoRegularFile() throws IOException {
    Files.createDirectory(marker);

    assertThat(GuestMarker.readFrom(root)).hasValueSatisfying(read -> assertThat(read.regularFile()).isFalse());
  }

  @Test
  void readsNoMoreOfAnOversizedMarkerThanOneByteBeyondTheToken() throws IOException {
    Files.writeString(marker, KernelEnvironment.TOKEN.repeat(10_000));

    assertThat(GuestMarker.readFrom(root)).hasValueSatisfying(read -> assertThat(read.content())
        .hasSize(KernelEnvironment.TOKEN.length() + 1));
  }

  @Test
  void readsNothingFromAMarkerItCannotOpen() throws IOException {
    Files.writeString(marker, KernelEnvironment.TOKEN);
    Files.setPosixFilePermissions(marker, PosixFilePermissions.fromString("---------"));

    assertThat(GuestMarker.readFrom(root)).hasValueSatisfying(read -> assertThat(read.content()).isEmpty());
  }
}
