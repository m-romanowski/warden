package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MacOsStatLayoutTest {

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @ValueSource(strings = {"linux-arm64", "linux-x64", "freebsd-x64", "darwin-ppc"})
  void leaseOnaPlatformWhoseStatLayoutItDoesNotKnowRefusesBeforeItReadsTheDirectory(String platform) {
    Path missing = scratch.resolve("missing");

    assertThatThrownBy(() -> MacOsSessionLease.acquire(missing, platform))
        .isExactlyInstanceOf(IOException.class)
        .hasMessage("The macOS session lease knows the struct stat layout and the fstat symbol of darwin-arm64 and darwin-x64 only,"
            + " and refuses to read one on " + platform);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void leaseOnThisMacReadsTheDirectory() throws IOException {
    Path missing = scratch.resolve("missing");

    assertThat(MacOsSessionLease.acquire(missing, CurrentPlatform.current()))
        .isInstanceOf(MacOsSessionLease.Gone.class);
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void leaseOnThisLinuxHostRefusesNamingItsPlatform() {
    Path missing = scratch.resolve("missing");

    assertThatThrownBy(() -> MacOsSessionLease.acquire(missing))
        .isExactlyInstanceOf(IOException.class)
        .hasMessageEndingWith(" and refuses to read one on " + CurrentPlatform.current());
  }
}
