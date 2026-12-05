package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LinuxSessionStateTest {

  @TempDir
  private Path profiles;

  @Test
  void profileUnloadedBetweenTheListingAndItsNameIsSkipped() throws IOException {
    Files.writeString(Files.createDirectories(profiles.resolve("warden_kept.1"))
        .resolve("name"), "warden_kept\n");
    Files.createDirectories(profiles.resolve("warden_unloaded.2"));

    assertThat(LinuxSessionState.wardenProfiles(profiles))
        .containsExactly("warden_kept");
  }

  @Test
  void nameThatExistsAndCannotBeReadFailsTheListing() throws IOException {
    Files.createDirectories(profiles.resolve("warden_odd.3")
        .resolve("name"));

    assertThat(catchThrowable(() -> LinuxSessionState.wardenProfiles(profiles)))
        .isInstanceOf(IOException.class);
  }
}
