package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class SessionSocketProfileContractTest {

  @Test
  void theClausesAreExactlyTheDocumentedOperationsOnTheDirectoryAndEveryAncestor() {
    String clauses = SessionSocketDirectory.clauses(Path.of("/r/ws-1"));

    assertThat(clauses)
        .isEqualTo(
            """
            (allow file-read* file-write* (subpath "/r/ws-1"))
            (deny file-write* (require-all (subpath "/r") (require-not (subpath "/r/ws-1"))))
            (deny file-write-acl file-write-create file-write-data file-write-flags file-write-mode file-write-mount \
            file-write-owner file-write-setugid file-write-times file-write-unlink file-write-unmount file-write-xattr \
            (require-all (subpath "/r") (require-not (subpath "/r/ws-1"))))
            (deny file-link file-clone (subpath "/r"))
            (allow network-bind (local unix-socket (subpath "/r/ws-1")))
            (allow network-outbound (remote unix-socket (subpath "/r/ws-1")))
            (deny file-write-create (require-all (vnode-type SOCKET) (require-not (subpath "/r/ws-1"))))
            (deny file-write-unlink (require-all (vnode-type SOCKET) (require-not (subpath "/r/ws-1"))))
            (deny file-write-create (require-all (subpath "/r/ws-1") (require-not (vnode-type SOCKET))))
            (deny file-link (subpath "/r/ws-1"))
            (deny file-write-unlink (subpath "/r/ws-1"))
            (deny file-write-acl file-write-mode file-write-flags file-write-owner (subpath "/r/ws-1"))
            (deny file-write-unlink file-clone (require-all (vnode-type DIRECTORY) (literal "/r/ws-1")))
            (deny file-write-create (literal "/r/ws-1"))
            (deny file-write-acl file-write-mode file-write-flags file-write-owner (literal "/r/ws-1"))
            (deny file-write-unlink file-clone (require-all (vnode-type DIRECTORY) (literal "/r")))
            (deny file-write-create (literal "/r"))
            (deny file-write-acl file-write-mode file-write-flags file-write-owner (literal "/r"))
            (deny file-write-unlink file-clone (require-all (vnode-type DIRECTORY) (literal "/")))
            (deny file-write-create (literal "/"))
            (deny file-write-acl file-write-mode file-write-flags file-write-owner (literal "/"))
            (deny file-read-data file-read-xattr (require-all (subpath "/r") (require-not (subpath "/r/ws-1")) (regex #"^.*/m[^/]*$") \
            (require-not (vnode-type DIRECTORY))))
            """
        );
  }

  @Test
  void theSessionRootDeniesLinkingOrCloningAnyFileUnderItIncludingTheSessionsOwn() {
    String restrictions = SessionSocketDirectory.restrictions(Path.of("/sessions/ws-own"));

    assertThat(restrictions)
        .contains("(deny file-link file-clone (subpath \"/sessions\"))\n");
  }

  @Test
  void theFilesystemGrantPrecedesCallerRulesAndTheRestrictionsFollowThem() {
    Path directory = Path.of("/r/ws-1");
    String profile = SeatbeltProfiles.generate(
        List.of(FilesystemRule.deny(RulePath.tree("/r"), "caller deny", AccessKind.WRITE)), 1, Optional.empty(), directory);

    int grant = profile.indexOf(SessionSocketDirectory.filesystemGrant(directory));
    int callerDeny = profile.indexOf("; caller deny");
    int restrictions = profile.indexOf(SessionSocketDirectory.restrictions(directory));

    assertThat(grant)
        .isNotNegative()
        .isLessThan(callerDeny);
    assertThat(restrictions)
        .isGreaterThan(callerDeny);
    assertThat(profile)
        .endsWith(SessionSocketDirectory.restrictions(directory));
  }

  @Test
  void theProtectedParentClauseFollowsEveryCallerGrantDenyAndException() {
    Path parent = Path.of("/sessions/warden-session-state");
    Path own = parent.resolve("ws-own");
    Path other = parent.resolve("ws-other");
    Path otherProfile = parent.resolve("warden-sandbox-profile-other.sb");
    List<List<FilesystemRule>> cases = List.of(
        List.of(FilesystemRule.allow(RulePath.tree("/sessions"), "caller T", AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.allow(RulePath.tree(parent), "caller P", AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.tree(parent), "caller deny P", AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.tree("/sessions"), "caller deny T", AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(parent), "caller exception P", AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.tree("/sessions"), "caller deny T", AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(other), "caller exception other D", AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.tree("/sessions"), "caller deny T", AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(otherProfile), "caller exception other profile", AccessKind.WRITE)),
        List.of(FilesystemRule.allow(RulePath.literal(otherProfile), "caller other profile", AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.tree(own), "caller deny own D", AccessKind.READ, AccessKind.WRITE)));
    String mandatory = "(deny file-write* (require-all (subpath \"/sessions/warden-session-state\") "
          + "(require-not (subpath \"/sessions/warden-session-state/ws-own\"))))";
    for (List<FilesystemRule> rules : cases) {
      String profile = SeatbeltProfiles.generate(rules, 1, Optional.empty(), own);
      assertThat(profile.indexOf(mandatory))
          .isGreaterThan(profile.lastIndexOf("; caller"));
      assertThat(profile.lastIndexOf(mandatory))
          .isEqualTo(profile.indexOf(mandatory));
    }
  }

  @Test
  void everyWriteOperationTheCallerCompilerEmitsHasAnEquallySpecificSessionProtection() {
    Path directory = Path.of("/sessions/ws-own");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree("/sessions"), "grant", AccessKind.values()),
        FilesystemRule.deny(RulePath.tree("/sessions/denied"), "deny", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal("/sessions/denied/leaf"), "exception", AccessKind.READ, AccessKind.WRITE));
    var matcher = java.util.regex.Pattern.compile("file-write(?:\\*|-[a-z-]+)")
        .matcher(SeatbeltProfiles.generate(rules, 1, Optional.empty()));
    java.util.Set<String> emitted = new java.util.TreeSet<>();
    while (matcher.find()) {
      emitted.add(matcher.group());
    }
    assertThat(emitted)
        .isNotEmpty()
        .isSubsetOf(SeatbeltFilePlace.DENIED_WRITES.split(" "));
    String restrictions = SessionSocketDirectory.restrictions(directory);
    assertThat(restrictions)
        .contains("(deny " + SessionSocketDirectory.SPECIFIC_WRITES + " (require-all (subpath \"/sessions\") (require-not (subpath"
            + " \"/sessions/ws-own\"))))");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void createPublishesTheOnDiskCaseOfParentsSpelledInAnotherCase(@TempDir Path temporary) throws IOException {
    Path real = Files.createDirectory(temporary.toRealPath()
        .resolve("Mixed"));

    SessionSocketDirectory directory = SessionSocketTestSupport.directory(real.resolveSibling("mIXED"));
    try {
      assertThat(directory.path()
          .getParent()
          .toString())
          .isEqualTo(real.toString());
    } finally {
      TestSessions.deleteOwnerless(directory.path());
    }
  }
}
