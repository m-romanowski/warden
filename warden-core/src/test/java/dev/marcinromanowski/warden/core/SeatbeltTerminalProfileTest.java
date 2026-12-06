package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class SeatbeltTerminalProfileTest {
  @ParameterizedTest
  @CsvSource({"NONE,false", "NONE,true", "INHERIT,false", "INHERIT,true", "EMBEDDED,false", "EMBEDDED,true"})
  void theRequestSelectsTerminalClausesInAllSixCombinations(TerminalMode mode, boolean ownPty) {
    String profile = profile(mode, ownPty);
    assertThat(profile)
        .contains("(allow file-read* file-write* (literal \"/dev/null\"))")
        .doesNotContain("hid-control")
        .doesNotContain("^/dev/tty[a-z0-9]+$");
    if (mode == TerminalMode.NONE && !ownPty) {
      assertThat(profile)
          .doesNotContain("/dev/tty", "/dev/ptmx", "WARDEN_TTY_");
    } else if (mode != TerminalMode.NONE) {
      assertThat(profile)
          .contains("(literal (param \"WARDEN_TTY_0\"))", "(literal (param \"WARDEN_TTY_1\"))",
              "(literal (param \"WARDEN_TTY_2\"))")
          .contains("(allow file-read* file-read-data file-read-metadata file-read-xattr "
              + "file-write* file-ioctl (literal \"/dev/tty\"))");
    }
    if (ownPty) {
      assertThat(profile)
          .contains("(allow file-ioctl (literal \"/dev/ptmx\"))")
          .contains("(allow file-read* file-read-data file-read-metadata file-read-xattr "
              + "file-write* file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))")
          .contains("(deny file-read* file-read-data file-read-metadata file-read-xattr "
              + "file-write* file-ioctl (regex (param \"WARDEN_EXISTING_TTYS\")))");
    } else {
      assertThat(profile)
          .doesNotContain("/dev/ptmx", "^/dev/ttys[0-9]+$", "WARDEN_EXISTING_TTYS");
    }
    assertThat(profile)
        .isEqualTo(profile(mode, ownPty));
  }

  @Test
  void devicePermissionsCannotBeReintroducedByTheCallersBroadFilesystemGrant() {
    String profile = profile(TerminalMode.NONE, false);
    String ceiling = "(deny file-write* (require-all (vnode-type CHARACTER-DEVICE) (require-not (literal \"/dev/null\"))))";
    assertThat(profile)
        .contains(ceiling);
    assertThat(profile.lastIndexOf("; broad caller grant"))
        .isLessThan(profile.indexOf(ceiling));
    assertThat(profile.indexOf("(allow file-read* file-write* (literal \"/dev/null\"))"))
        .isLessThan(profile.indexOf("; broad caller grant"));
    assertThat(profile)
        .contains("(deny file-ioctl (vnode-type CHARACTER-DEVICE))");
  }

  private String profile(TerminalMode mode, boolean ownPty) {
    return SeatbeltProfiles.generate(request(mode, ownPty)
        .build(), 1, Optional.empty(), Path.of("/private/tmp/ws-terminal"));
  }

  @ParameterizedTest
  @CsvSource({"NONE,false,ALLOW", "NONE,true,ALLOW", "INHERIT,false,ALLOW", "INHERIT,true,ALLOW",
      "EMBEDDED,false,ALLOW", "EMBEDDED,true,ALLOW", "NONE,false,ALLOW_EXCEPTION", "NONE,true,ALLOW_EXCEPTION",
      "INHERIT,false,ALLOW_EXCEPTION", "INHERIT,true,ALLOW_EXCEPTION", "EMBEDDED,false,ALLOW_EXCEPTION",
      "EMBEDDED,true,ALLOW_EXCEPTION"})
  void theMandatoryDeviceCeilingFollowsExplicitDeviceGrantsInEveryTerminalCombination(
      TerminalMode mode,
      boolean ownPty,
      Decision decision
  ) {
    String profile = SeatbeltProfiles.generate(request(mode, ownPty)
        .filesystemRule(new FilesystemRule(RulePath.literal("/dev/zero"), Set.of(AccessKind.WRITE), decision,
            "explicit device compatibility probe"))
        .build(), 1, Optional.empty(), Path.of("/private/tmp/ws-terminal"));
    String ceiling = "(deny file-write* (require-all (vnode-type CHARACTER-DEVICE) (require-not (literal \"/dev/null\"))))";
    assertThat(profile.indexOf("; explicit device compatibility probe"))
        .isNotNegative();
    assertThat(profile.indexOf(ceiling))
        .isGreaterThan(profile.indexOf("; explicit device compatibility probe"));
    assertThat(profile)
        .contains("(deny file-ioctl (vnode-type CHARACTER-DEVICE))")
        .contains("(require-not (require-any (literal \"/dev/null\") (literal \"/dev/zero\") "
            + "(literal \"/dev/urandom\") (literal \"/dev/random\")))");
  }

  @ParameterizedTest
  @CsvSource({"NONE,false", "NONE,true", "INHERIT,false", "INHERIT,true", "EMBEDDED,false", "EMBEDDED,true"})
  void bootstrapDevicesAreNotReallowedAfterCallerReadRestrictions(TerminalMode mode, boolean ownPty) {
    String profile = SeatbeltProfiles.generate(request(mode, ownPty)
        .filesystemRule(FilesystemRule.deny(RulePath.literal("/dev/zero"), "explicit bootstrap device refusal", AccessKind.READ))
        .build(), 1, Optional.empty(), Path.of("/private/tmp/ws-terminal"));
    assertThat(profile)
        .doesNotContain("(allow file-read* file-read-data file-read-metadata file-read-xattr "
            + "(literal \"/dev/zero\") (literal \"/dev/urandom\") (literal \"/dev/random\"))")
        .doesNotContain("(allow file-read* file-read-data file-read-metadata file-read-xattr "
            + "file-write* (literal \"/dev/null\"))");
    assertThat(profile.indexOf("(allow file-read* (subpath \"/bin\")"))
        .isLessThan(profile.indexOf("; explicit bootstrap device refusal"));
    assertThat(profile.indexOf("(allow file-read* file-write* (literal \"/dev/null\"))"))
        .isLessThan(profile.indexOf("; explicit bootstrap device refusal"));
  }

  private SandboxLaunchRequestBuilder request(TerminalMode mode, boolean ownPty) {
    var builder = SandboxLaunchRequest.command("tool")
        .sandboxRoot(Path.of("/work"))
        .logFile(Path.of("/work/output.log")
        .toFile())
        .terminalMode(mode)
        .allowOwnPtyReadingUsersTerminals(ownPty)
        .allowFilesystem(RulePath.tree(Path.of("/")), "broad caller grant", AccessKind.READ, AccessKind.WRITE);
    if (mode == TerminalMode.EMBEDDED) {
      builder.embeddedTerminal(_ -> {
        throw new java.io.IOException("not invoked by profile generation");
      });
    }
    return builder;
  }
}
