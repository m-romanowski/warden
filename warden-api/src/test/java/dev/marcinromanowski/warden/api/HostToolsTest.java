package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HostToolsTest {

  private static final String SHA = "a".repeat(64);

  @Test
  void completeLinuxSetBuildsWithEveryPathAsGiven() {
    LinuxHostTools tools = linux()
        .build();

    assertThat(tools)
        .isEqualTo(new LinuxHostTools(Path.of("/usr/bin/sudo"), Path.of("/usr/bin/bwrap"), Path.of("/usr/bin/socat"),
            Path.of("/usr/bin/sleep"), Path.of("/bin/sh"), Map.of()));
  }

  @ParameterizedTest
  @ValueSource(strings = {"sudo", "bwrap", "socat", "sleep", "shell"})
  void linuxSetMissingOneToolNamesIt(String missing) {
    LinuxHostToolsBuilder builder = LinuxHostTools.builder();
    for (String tool : new String[] {"sudo", "bwrap", "socat", "sleep", "shell"}) {
      if (!tool.equals(missing)) {
        set(builder, tool, Path.of("/usr/bin/" + tool));
      }
    }

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("LinuxHostTools needs the absolute path of " + missing + ". warden looks nothing up on PATH, so the embedding"
            + " application names every host tool warden runs");
  }

  @Test
  void relativeToolIsRefusedNamingWhatWasGiven() {
    LinuxHostToolsBuilder builder = linux()
        .socat(Path.of("socat"));

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("socat is given as \"socat\", which is not an absolute path. warden searches no PATH and no working directory, so"
            + " name the file by its absolute path");
  }

  @Test
  void toolWithDotSegmentIsRefusedRatherThanNormalized() {
    LinuxHostToolsBuilder builder = linux()
        .sleep(Path.of("/usr/bin/../bin/sleep"));

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("sleep is given as \"/usr/bin/../bin/sleep\", which holds a \".\" or \"..\" segment");
  }

  @Test
  void nullToolIsRefusedByTheConstructor() {
    assertThatThrownBy(() -> new LinuxHostTools(null, Path.of("/b"), Path.of("/c"), Path.of("/d"), Path.of("/e"), Map.of()))
        .isInstanceOf(NullPointerException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"bwrap", "socat", "sleep", "shell"})
  void copiedToolTakesItsSha256(String tool) {
    assertThat(linux()
        .copied(tool, SHA)
        .build()
        .copiedSha256())
        .containsExactly(Map.entry(tool, SHA));
  }

  @Test
  void sudoCannotBeCopiedFromTreeTheUserOwns() {
    LinuxHostToolsBuilder builder = linux()
        .copied("sudo", SHA);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("sudo cannot be copied from a tree the launching user owns");
  }

  @ParameterizedTest
  @ValueSource(strings = {"abc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ""})
  void copiedToolWithoutSha256OfSixtyFourLowercaseDigitsIsRefused(String digest) {
    LinuxHostToolsBuilder builder = linux()
        .copied("socat", digest);

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("the sha256 given for socat is not 64 lowercase hexadecimal digits");
  }

  @Test
  void completeMacOsSetBuildsAndMissingToolIsNamed() {
    assertThat(MacOsHostTools.builder()
        .sandboxExec(Path.of("/usr/bin/sandbox-exec"))
        .netstat(Path.of("/usr/sbin/netstat"))
        .build())
        .isEqualTo(new MacOsHostTools(Path.of("/usr/bin/sandbox-exec"), Path.of("/usr/sbin/netstat")));
    assertThatThrownBy(() -> MacOsHostTools.builder()
        .sandboxExec(Path.of("/usr/bin/sandbox-exec"))
        .build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("MacOsHostTools needs the absolute path of netstat.");
    assertThatThrownBy(() -> new MacOsHostTools(Path.of("sandbox-exec"), Path.of("/usr/sbin/netstat")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("sandboxExec is given as \"sandbox-exec\", which is not an absolute path.");
  }

  private static LinuxHostToolsBuilder linux() {
    return LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"));
  }

  private static void set(LinuxHostToolsBuilder builder, String tool, Path path) {
    switch (tool) {
      case "sudo" -> builder.sudo(path);
      case "bwrap" -> builder.bwrap(path);
      case "socat" -> builder.socat(path);
      case "sleep" -> builder.sleep(path);
      default -> builder.shell(path);
    }
  }
}
