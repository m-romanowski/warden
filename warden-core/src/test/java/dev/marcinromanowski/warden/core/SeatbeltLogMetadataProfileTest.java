package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class SeatbeltLogMetadataProfileTest {

  @ParameterizedTest
  @ValueSource(strings = {"missing", "parent-link", "leaf-link"})
  void grantsOnlyMetadataAtTheLogsResolvedName(String spelling, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path target = real.resolve("output.log");
    Path log = target;
    if (spelling.equals("parent-link")) {
      log = Files.createSymbolicLink(base.resolve("link"), real)
          .resolve("output.log");
    } else if (spelling.equals("leaf-link")) {
      Files.createFile(target);
      log = Files.createSymbolicLink(base.resolve("link.log"), target);
    }

    String profile = generate(request(base, log));

    assertThat(profile)
        .contains(clause("allow", "file-read-metadata", target))
        .doesNotContain(clause("allow", "file-read*", target), clause("allow", "file-read-data", target));
  }

  @ParameterizedTest
  @EnumSource(TerminalMode.class)
  void grantsNoLogMetadataWhenTheModeDoesNotUseTheLog(TerminalMode mode, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path log = base.resolve("unused.log");
    SandboxLaunchRequestBuilder request = request(base, log)
        .terminalMode(mode);
    if (mode == TerminalMode.EMBEDDED) {
      request.embeddedTerminal(_ -> {
        throw new IOException("not invoked by profile generation");
      });
    }
    String profile = generate(request);
    if (mode == TerminalMode.NONE) {
      assertThat(profile)
          .contains(clause("allow", "file-read-metadata", log));
    } else {
      assertThat(profile)
          .doesNotContain("inherited log metadata", log.toString());
    }
  }

  @Test
  void theCallersDenyStillRefusesMetadataThroughEitherSpelling(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path log = Files.createSymbolicLink(base.resolve("link"), real)
        .resolve("output.log");
    Path target = real.resolve("output.log");
    String profile = generate(request(base, log)
        .denyFilesystem(RulePath.literal(log), "log must stay unreadable", AccessKind.READ));

    assertThat(profile)
        .contains(clause("deny", "file-read-metadata", log), clause("deny", "file-read-metadata", target));
    assertThat(profile.indexOf(clause("allow", "file-read-metadata", target)))
        .isLessThan(profile.indexOf(clause("deny", "file-read-metadata", target)));
  }

  private static SandboxLaunchRequestBuilder request(Path root, Path log) {
    return SandboxLaunchRequest.command("tool")
        .sandboxRoot(root)
        .logFile(log.toFile());
  }

  private static String generate(SandboxLaunchRequestBuilder request) {
    return SeatbeltProfiles.generate(request.build(), 1080, Optional.empty(), Path.of("/private/tmp/session"));
  }

  private static String clause(String decision, String operation, Path target) {
    return "(" + decision + " " + operation + " (regex #\""
        + SeatbeltGlobTranslator.toRegex(RulePath.literal(target)) + "\"))";
  }
}
