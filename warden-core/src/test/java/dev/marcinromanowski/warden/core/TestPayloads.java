package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

final class TestPayloads {

  static final String LOCATION_PROPERTY = "warden.testPayloads";
  static final String PROVISIONING_SCRIPT = "scripts/provision-macos-test-payloads.sh";
  static final String COMMAND_LINE_TOOLS = "/Library/Developer/CommandLineTools";
  static final String HOMEBREW = "/opt/homebrew";

  private TestPayloads() {
  }

  static String root() {
    assertThat(System.getProperties())
        .containsKey(LOCATION_PROPERTY);
    Path location = Path.of(System.getProperty(LOCATION_PROPERTY));
    if (!Files.isDirectory(location)) {
      return location.toString();
    }
    try {
      return location.toRealPath()
          .toString();
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  static String tools() {
    return root() + "/tools";
  }

  static String probes() {
    return root() + "/probes";
  }

  static String goRoot() {
    return root() + "/go";
  }

  static String go() {
    return provisioned(goRoot() + "/bin/go");
  }

  static String bun() {
    return provisioned(tools() + "/bun-darwin-aarch64/bun");
  }

  static String opencode() {
    return provisioned(tools() + "/opencode/opencode");
  }

  static String goProbe() {
    return provisioned(probes() + "/goprobe");
  }

  static String rustProbe() {
    return provisioned(probes() + "/rustprobe");
  }

  static String python() {
    return provisioned(HOMEBREW + "/opt/python@3.15/bin/python3.15");
  }

  static String node() {
    return provisioned(HOMEBREW + "/opt/node@24/bin/node");
  }

  static String git() {
    return provisioned(COMMAND_LINE_TOOLS + "/usr/bin/git");
  }

  static String provisioned(String executable) {
    assertThat(unprovisioned(Path.of(executable)))
        .isEmpty();
    return executable;
  }

  private static Optional<UnprovisionedPayload> unprovisioned(Path executable) {
    if (Files.isExecutable(executable)) {
      return Optional.empty();
    }
    return Optional.of(new UnprovisionedPayload(executable, PROVISIONING_SCRIPT + " " + root()));
  }
}
