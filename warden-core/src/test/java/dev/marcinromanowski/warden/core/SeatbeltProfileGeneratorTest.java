package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class SeatbeltProfileGeneratorTest {

  private static final int PROXY_PORT = 18080;
  private static final String WORKSPACE_ROOT_PATTERN = "/workspace/**";
  private static final String FILE_READ_OPERATION = "file-read*";
  private static final Pattern CLAUSE_OPERATIONS = Pattern.compile("\\((?:allow|deny) ([a-z0-9-*? ]+?)(?= \\(|\\)|$)", Pattern.MULTILINE);

  @Test
  void deniesEverythingByDefault() {
    String profile = generate(List.of());

    assertThat(profile)
        .contains("(deny default)");
  }

  @Test
  void pinsNetworkOutboundToTheLocalProxyPortOnly() {
    String profile = generate(List.of());

    assertThat(profile)
        .contains("(deny network*)")
        .contains("(allow network-outbound (remote tcp \"localhost:" + PROXY_PORT + "\"))");
  }

  @Test
  void omitsNetworkBindClauseWhenNoListenPortIsGiven() {
    String profile = generate(List.of());

    assertThat(profile)
        .doesNotContain("network-bind");
  }

  @Test
  void pinsNetworkBindToTheExactGivenPortWithNoAddressWildcard() {
    String profile = SeatbeltProfiles.generate(List.of(), PROXY_PORT, Optional.of(4096), SeatbeltServiceGrants.DECIDED);

    assertThat(profile)
        .contains("(allow network-bind (local tcp \"localhost:4096\"))")
        .doesNotContain("(local ip)");
  }

  @Test
  void emitsAllowClauseForAllowedWorkspaceRoot() {
    FilesystemRule workspaceWrite = rule(Set.of(AccessKind.WRITE), RulePath.glob(WORKSPACE_ROOT_PATTERN), Decision.ALLOW);

    String profile = generate(List.of(workspaceWrite));

    assertThat(profile)
        .contains(allowClause("file-write*", WORKSPACE_ROOT_PATTERN));
  }

  @Test
  void denyCarveOutInsideBroaderAllowEmitsTheDenyClauseAfterTheAllowClause() {
    FilesystemRule denyCredential = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env"), Decision.DENY);
    FilesystemRule allowWorkspace = rule(Set.of(AccessKind.READ), RulePath.glob(WORKSPACE_ROOT_PATTERN), Decision.ALLOW);
    String profile = SeatbeltProfiles.generate(
        List.of(denyCredential, allowWorkspace), PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED
    );

    String denyClause = denyClause(FILE_READ_OPERATION, "**/.env");
    String allowClause = allowClause(FILE_READ_OPERATION, WORKSPACE_ROOT_PATTERN);
    assertThat(profile)
        .contains(denyClause)
        .contains(allowClause);
    assertThat(profile.indexOf(allowClause))
        .isLessThan(profile.indexOf(denyClause));
  }

  @Test
  void asksFoldToDenyBecauseThereIsNoSynchronousApprovalChannelAtTheSyscallBoundary() {
    FilesystemRule askRule = rule(Set.of(AccessKind.WRITE), RulePath.glob("/workspace/scratch/**"), Decision.ASK);

    String profile = generate(List.of(askRule));

    assertThat(profile)
        .contains(denyClause("file-write*", "/workspace/scratch/**"))
        .doesNotContain(allowClause("file-write*", "/workspace/scratch/**"));
  }

  @Test
  void externalDirectoryAloneGrantsTraversalWithoutTheListing() {
    FilesystemRule externalDirectoryOnly = rule(
        Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.literal("/some/external/root"), Decision.ALLOW
    );

    String profile = generate(List.of(externalDirectoryOnly));

    assertThat(profile)
        .contains(allowClause("file-read-metadata", "/some/external/root"))
        .doesNotContain(allowClause(FILE_READ_OPERATION, "/some/external/root"));
  }

  @Test
  void readAndExternalDirectoryTogetherGrantTheListingTheReadAsksFor() {
    FilesystemRule both = rule(
        Set.of(AccessKind.READ, AccessKind.EXTERNAL_DIRECTORY), RulePath.literal("/some/external/root"), Decision.ALLOW
    );

    String profile = generate(List.of(both));

    assertThat(profile)
        .contains(allowClause(FILE_READ_OPERATION, "/some/external/root"))
        .doesNotContain(allowClause("file-read-metadata", "/some/external/root"));
  }

  @Test
  void readDenyOutranksAnExternalDirectoryAllowOverTheSamePath() {
    List<FilesystemRule> rules = List.of(
        rule(Set.of(AccessKind.READ), RulePath.glob("/tree/**"), Decision.DENY),
        rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.glob("/tree/**"), Decision.ALLOW)
    );

    String profile = generate(rules);

    assertThat(profile.indexOf(denyClause(FILE_READ_OPERATION, "/tree/**")))
        .isGreaterThan(profile.indexOf(allowClause("file-read-metadata", "/tree/**")));
  }

  @Test
  void everyDenyIsEmittedAfterEveryOrdinaryAllowWhicheverOrderTheCallerGaveThemIn() {
    FilesystemRule allowTree = rule(Set.of(AccessKind.READ), RulePath.glob("/tree/**"), Decision.ALLOW);
    FilesystemRule denyFile = rule(Set.of(AccessKind.READ), RulePath.glob("/tree/secret"), Decision.DENY);

    String allowFirst = generate(List.of(allowTree, denyFile));
    String denyFirst = generate(List.of(denyFile, allowTree));

    assertThat(allowFirst)
        .isEqualTo(denyFirst);
    assertThat(allowFirst.indexOf(denyClause(FILE_READ_OPERATION, "/tree/secret")))
        .isGreaterThan(allowFirst.indexOf(allowClause(FILE_READ_OPERATION, "/tree/**")));
  }

  @Test
  void declaredExceptionIsEmittedAfterTheDenyThatCoversIt() {
    FilesystemRule exception = rule(
        Set.of(AccessKind.READ), RulePath.glob("/tree/.env.example"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyGlob = rule(Set.of(AccessKind.READ), RulePath.glob("/tree/.env*"), Decision.DENY);

    String profile = generate(List.of(exception, denyGlob));

    assertThat(profile)
        .containsSubsequence(
            denyClause(FILE_READ_OPERATION, "/tree/.env*"),
            exceptionClause(FILE_READ_OPERATION, "/tree/.env.example")
        );
  }

  @Test
  void filtersOnlyAnExceptionAndOnlyAgainstTheDirectory() {
    FilesystemRule exception = rule(
        Set.of(AccessKind.READ), RulePath.glob("/tree/.env.example"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule ordinaryAllow = rule(Set.of(AccessKind.READ), RulePath.glob("/tree/notes.txt"), Decision.ALLOW);
    FilesystemRule deny = rule(Set.of(AccessKind.READ), RulePath.glob("/tree/.env*"), Decision.DENY);

    String profile = generate(List.of(exception, ordinaryAllow, deny));

    assertThat(profile)
        .contains(exceptionClause(FILE_READ_OPERATION, "/tree/.env.example"))
        .contains(allowClause(FILE_READ_OPERATION, "/tree/notes.txt"))
        .contains(denyClause(FILE_READ_OPERATION, "/tree/.env*"));
  }

  @Test
  void filtersAnExceptionOnEveryOperationItCouldReachTheDirectoryThrough() {
    FilesystemRule readException = rule(
        Set.of(AccessKind.READ), RulePath.glob("/tree/r.txt"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule writeException = rule(
        Set.of(AccessKind.WRITE), RulePath.glob("/tree/w.txt"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule execException = rule(
        Set.of(AccessKind.EXECUTE), RulePath.glob("/tree/x.bin"), Decision.ALLOW_EXCEPTION
    );
    String profile = generate(List.of(readException, writeException, execException));

    assertThat(profile)
        .contains(exceptionClause(FILE_READ_OPERATION, "/tree/r.txt"))
        .contains(exceptionClause("file-write*", "/tree/w.txt"))
        .contains(exceptionClause("process-exec", "/tree/x.bin"));
  }

  @Test
  void filtersEveryClauseAnExceptionEmits() {
    String profile = generate(List.of(
        new FilesystemRule(
            RulePath.literal("/tree/r.txt"), Set.of(AccessKind.READ), Decision.ALLOW_EXCEPTION, "exception over r"
        ),
        new FilesystemRule(
            RulePath.literal("/tree/w.txt"), Set.of(AccessKind.WRITE), Decision.ALLOW_EXCEPTION, "exception over w"
        ),
        new FilesystemRule(
            RulePath.literal("/tree/x.bin"), Set.of(AccessKind.EXECUTE), Decision.ALLOW_EXCEPTION, "exception over x"
        ),
        new FilesystemRule(
            RulePath.literal("/tree/d.txt"), Set.of(AccessKind.READ, AccessKind.EXTERNAL_DIRECTORY),
            Decision.ALLOW_EXCEPTION, "exception over d"
        )
    ));
    List<String> exceptionClauses = profile.lines()
        .filter(line -> line.startsWith("(allow ") && line.contains("; exception over "))
        .toList();

    assertThat(String.join("\n", exceptionClauses))
        .contains("(allow file-read-data ")
        .contains("(allow file-read-metadata ")
        .contains("(allow file-read-xattr ")
        .contains("(allow file-write-create ")
        .contains("(allow file-write-unlink ");
    assertThat(exceptionClauses)
        .allSatisfy(clause -> assertThat(clause)
            .contains("(require-not (vnode-type DIRECTORY))"));
  }

  @Test
  void pinsTheAncestorsOfAskRulesAsItDoesForDenies() {
    RulePath key = RulePath.literal("/workspace/vault/key");

    assertThat(generate(List.of(rule(Set.of(AccessKind.READ), key, Decision.ASK))))
        .contains(containerDenyClause("file-write-unlink", "/workspace/vault"))
        .contains(containerDenyClause("file-clone", "/workspace/vault"));
    assertThat(generate(List.of(rule(Set.of(AccessKind.READ), key, Decision.ALLOW))))
        .doesNotContain(containerDenyClause("file-write-unlink", "/workspace/vault"))
        .doesNotContain(containerDenyClause("file-clone", "/workspace/vault"));
  }

  @Test
  void locksEachPinnedAncestorAgainstBothWaysOfRelocatingIt() {
    FilesystemRule deny = rule(
        Set.of(AccessKind.READ), RulePath.literal("/tree/sub/secret.txt"), Decision.DENY
    );

    String profile = generate(List.of(deny));

    assertThat(profile)
        .contains(containerDenyClause("file-write-unlink", "/tree/sub"))
        .contains(containerDenyClause("file-clone", "/tree/sub"))
        .contains(containerDenyClause("file-write-unlink", "/tree"))
        .contains(containerDenyClause("file-clone", "/tree"));
  }

  @ParameterizedTest
  @EnumSource(value = AccessKind.class, names = "LOCK", mode = EnumSource.Mode.EXCLUDE)
  void locksThePinnedAncestorsOfEveryDenyThatMediatesAnything(AccessKind kind) {
    FilesystemRule deny = rule(Set.of(kind), RulePath.literal("/tree/sub/secret.txt"), Decision.DENY);

    String profile = generate(List.of(deny));

    assertThat(profile)
        .contains(containerDenyClause("file-write-unlink", "/tree/sub"))
        .contains(containerDenyClause("file-clone", "/tree/sub"));
  }

  @Test
  void grantsTheShellSelectionLinkMetadataAloneByItsOneName() {
    String profile = generate(List.of());

    assertThat(profile)
        .contains("(allow file-read-metadata (literal \"/var\") (literal \"/tmp\") (literal \"/etc\")"
            + " (literal \"/dev\") (literal \"/private/var/select/sh\"))");
    assertThat(profile.lines()
        .filter(line -> line.contains("/private/var/select")))
        .hasSize(1);
  }

  @Test
  void deniesTheReadLeavesTheBootstrapItselfNamesNarrowly() {
    FilesystemRule denyDevice = rule(Set.of(AccessKind.READ), RulePath.literal("/dev"), Decision.DENY);

    String profile = generate(List.of(denyDevice));

    assertThat(profile)
        .contains("(allow file-read-data (literal \"/\") (literal \"/dev\"))")
        .contains(denyClause("file-read-data", "/dev"))
        .contains(denyClause("file-read-metadata", "/dev"));
  }

  @Test
  void denyOverSubtreeAlsoNamesTheContainerTheSubtreePatternNeverMatches() {
    FilesystemRule denySubtree = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("/tree/secrets/**"), Decision.DENY
    );

    String profile = generate(List.of(denySubtree));

    assertThat(profile)
        .contains(containerDenyClause(FILE_READ_OPERATION, "/tree/secrets"))
        .contains(containerDenyClause("file-write*", "/tree/secrets"));
  }

  @Test
  void readAllowOverSubtreeReadsItsContainerAsDirectoryAloneAndWritesNoneOfIt() {
    FilesystemRule allowSubtree = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("/tree/work/**"), Decision.ALLOW
    );

    String profile = generate(List.of(allowSubtree));

    assertThat(profile)
        .contains("(allow file-read* (require-all (regex #\"^/tree/work$\") (vnode-type DIRECTORY)))")
        .doesNotContain(allowClause(FILE_READ_OPERATION, "/tree/work"))
        .doesNotContain("(allow file-write* (regex #\"^/tree/work$\")")
        .doesNotContain("(allow file-write* (require-all (regex #\"^/tree/work$\")");
  }

  @Test
  void executeGetsItsOwnOperationRatherThanTheReadClause() {
    FilesystemRule executableOnly = rule(Set.of(AccessKind.EXECUTE), RulePath.literal("/tools/backend"), Decision.ALLOW);

    String profile = generate(List.of(executableOnly));

    assertThat(profile)
        .contains(allowClause("process-exec", "/tools/backend"))
        .doesNotContain(allowClause(FILE_READ_OPERATION, "/tools/backend"));
  }

  @Test
  void addsTheUnlinkDenyForEveryShapeOfReadDeny() {
    List<FilesystemRule> rules = List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal("/nowhere-warden/w/secret.txt"), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/.env"), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.tree("/nowhere-warden/w/keys"), Decision.DENY)
    );

    String profile = generate(rules);

    assertThat(profile)
        .contains(denyClause("file-write-unlink", "/nowhere-warden/w/secret.txt"))
        .contains(denyClause("file-write-unlink", "**/.env"))
        .contains(denyClause("file-write-unlink", "/nowhere-warden/w/keys/**"));
  }

  @Test
  void denyOnExecuteAloneRefusesTheExecAndLeavesTheReadAlone() {
    List<FilesystemRule> rules = List.of(rule(Set.of(AccessKind.EXECUTE), RulePath.literal("/tools/backend"), Decision.DENY));

    String profile = generate(rules);

    assertThat(profile)
        .contains(denyClause("process-exec", "/tools/backend"))
        .doesNotContain(denyClause(FILE_READ_OPERATION, "/tools/backend"));
  }

  @Test
  void acceptsDenyOnReadAndExecuteTogetherAndEmitsBoth() {
    FilesystemRule unreadable = rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.glob("**/*.sh"), Decision.DENY);

    String profile = generate(List.of(unreadable));

    assertThat(profile)
        .contains(denyClause(FILE_READ_OPERATION, "**/*.sh"))
        .contains(denyClause("process-exec", "**/*.sh"));
  }

  @Test
  void refusesTheDenyThisPlatformWouldCarryAsNothing() {
    FilesystemRule unlockable = rule(Set.of(AccessKind.LOCK), RulePath.glob("/state/**"), Decision.DENY);

    assertThatCode(() -> generate(List.of(unlockable)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.UNSUPPORTED_ON_THIS_PLATFORM)
        .hasMessageContaining("cannot mediate");
  }

  @Test
  void carriesTheReadHalfOfTheDenyAndDropsTheLockHalfItCannotExpress() {
    FilesystemRule mixed = rule(
        Set.of(AccessKind.LOCK, AccessKind.READ), RulePath.glob("/state/**"), Decision.DENY
    );
    FilesystemRule readOnly = rule(Set.of(AccessKind.READ), RulePath.glob("/state/**"), Decision.DENY);

    assertThat(generate(List.of(mixed)))
        .contains(denyClause(FILE_READ_OPERATION, "/state/**"))
        .isEqualTo(generate(List.of(readOnly)));
  }

  @Test
  void leavesTheAllowThatNamesOnlyLockAloneAndEmitsNothingForIt() {
    FilesystemRule lockable = rule(Set.of(AccessKind.LOCK), RulePath.glob("/state/**"), Decision.ALLOW);

    assertThat(generate(List.of(lockable)))
        .isEqualTo(generate(List.of()));
  }

  @Test
  void lockContributesNoClauseBecauseMacOsMediatesLockingThroughTheDescriptor() {
    FilesystemRule lockable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.LOCK), RulePath.glob("/state/**"), Decision.ALLOW
    );
    FilesystemRule sameWithoutLock = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("/state/**"), Decision.ALLOW
    );

    String withLockRule = generate(List.of(lockable));

    assertThat(withLockRule)
        .contains(allowClause(FILE_READ_OPERATION, "/state/**"))
        .isEqualTo(generate(List.of(sameWithoutLock)));
  }

  @Test
  void rejectsNonPositiveProxyPort() {
    assertThatThrownBy(() -> SeatbeltProfiles.generate(List.of(), 0, Optional.empty(), SeatbeltServiceGrants.DECIDED))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void rejectsNonPositiveListenPort() {
    List<FilesystemRule> filesystemRules = List.of();
    Optional<Integer> listenPort = Optional.of(0);

    assertThatThrownBy(() -> SeatbeltProfiles.generate(filesystemRules, PROXY_PORT, listenPort, SeatbeltServiceGrants.DECIDED))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void rejectsReasonContainingLineBreak() {
    FilesystemRule ruleWithNewlineInReason = new FilesystemRule(
        RulePath.glob("/workspace/**"),
        Set.of(AccessKind.READ),
        Decision.ALLOW,
        "harmless\n(allow file-read* (regex #\"^.*$\"))"
    );
    List<FilesystemRule> filesystemRules = List.of(ruleWithNewlineInReason);

    assertThatThrownBy(() -> generate(filesystemRules))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  @Test
  void emitsNoKeystrokeInjectionOperationForAnyRuleTheCallerCanWrite() {
    String profile = generate(everyKindBothWays());

    assertThat(operationsIn(profile))
        .isSubsetOf(
            "file-read-data", FILE_READ_OPERATION, "file-read-metadata", "file-read-xattr", "file-write*",
            "file-write-unlink", "file-write-create", "file-write-acl", "file-write-data", "file-write-flags", "file-write-mode",
            "file-write-mount", "file-write-owner", "file-write-setugid", "file-write-times", "file-write-unmount", "file-write-xattr",
            "file-link", "file-clone", "file-ioctl",
            "process-exec", "process-fork", "process-info*", "process-info-listpids", "signal", "sysctl-read",
            "syscall-unix", "mach-lookup", "iokit-open", "network*", "network-outbound", "network-bind", "network-inbound", "default"
        );
  }

  @ParameterizedTest
  @EnumSource(SeatbeltServiceScope.class)
  void narrowsSysctlAndProcessInformationByTheseClausesInThisOrderWhateverTheCallerWrites(SeatbeltServiceScope scope) {
    SeatbeltServiceGrants grants = new SeatbeltServiceGrants(scope, List.of(), SeatbeltSignalTarget.CHILDREN);

    String profile = SeatbeltProfiles.generate(everyKindBothWays(), PROXY_PORT, Optional.of(4096), grants);

    assertThat(profile.lines()
        .filter(line -> line.contains("sysctl") || line.contains("process-info") || line.contains("syscall")))
        .containsExactly(
            "(allow sysctl-read)",
            "(deny sysctl-read (sysctl-name-prefix \"kern.procargs\") (with errno EINVAL))",
            "(deny sysctl-read (sysctl-name-regex #\"^net\\..*pcblist\"))",
            "(deny process-info*)",
            "(allow process-info* (target same-sandbox))",
            "(deny syscall-unix (syscall-number 459))",
            "(deny syscall-unix (syscall-number 251))",
            "(deny syscall-unix (syscall-number 252))",
            "(deny syscall-unix (syscall-number 253))",
            "(deny syscall-unix (syscall-number 254))",
            "(deny syscall-unix (syscall-number 255))",
            "(deny syscall-unix (syscall-number 256))",
            "(deny syscall-unix (syscall-number 258))",
            "(deny syscall-unix (syscall-number 259))",
            "(deny syscall-unix (syscall-number 260))",
            "(deny syscall-unix (syscall-number 261))",
            "(deny syscall-unix (syscall-number 262))",
            "(deny syscall-unix (syscall-number 263))",
            "(deny syscall-unix (syscall-number 264))",
            "(deny syscall-unix (syscall-number 265))",
            "(deny syscall-unix (syscall-number 418))",
            "(deny syscall-unix (syscall-number 419))",
            "(deny sysctl-read (sysctl-name-prefix \"kern.skywalk.stats.\"))",
            "(deny sysctl-read (sysctl-name-prefix \"net.cfil.\"))",
            "(deny sysctl-read (sysctl-name-prefix \"debug.bpf\"))",
            "(deny sysctl-read (sysctl-name-prefix \"net.link.generic.system.get_ports_used\"))",
            "(deny sysctl-read (sysctl-name-prefix \"kern.memacct\"))",
            "(allow process-info-listpids)"
        );
  }

  @ParameterizedTest(name = "{0} is syscall {1}")
  @CsvSource({
      "semsys,251", "msgsys,252", "shmsys,253", "semctl,254", "semget,255", "semop,256", "msgctl,258", "msgget,259",
      "msgsnd,260", "msgrcv,261", "shmat,262", "shmctl,263", "shmdt,264", "shmget,265", "msgsnd_nocancel,418",
      "msgrcv_nocancel,419"
  })
  void deniesEachSysvIpcSyscallBecauseItsObjectsAreHostWideAndOutliveTheSession(String name, int number) {
    String profile = generate(List.of());

    assertThat(profile.lines())
        .contains("(deny syscall-unix (syscall-number " + number + "))");
  }

  @ParameterizedTest
  @EnumSource(SeatbeltServiceScope.class)
  void hidControlStaysOutOfTheProfileWhateverTheGrantReaches(SeatbeltServiceScope scope) {
    List<String> services = scope == SeatbeltServiceScope.NAMED_SERVICES ? List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP) : List.of();
    SeatbeltServiceGrants grants = new SeatbeltServiceGrants(scope, services, SeatbeltSignalTarget.SAME_SANDBOX);

    String profile = SeatbeltProfiles.generate(List.of(), PROXY_PORT, Optional.of(4096), grants);

    assertThat(profile)
        .doesNotContain("hid-control");
  }

  private static List<FilesystemRule> everyKindBothWays() {
    List<FilesystemRule> everyKindBothWays = new ArrayList<>();
    for (AccessKind kind : AccessKind.values()) {
      for (Decision decision : Decision.values()) {
        boolean lockOnlyDeny = kind == AccessKind.LOCK
            && decision != Decision.ALLOW
            && decision != Decision.ALLOW_EXCEPTION;
        boolean addressOnlyException = kind == AccessKind.EXTERNAL_DIRECTORY
            && decision == Decision.ALLOW_EXCEPTION;
        boolean refusedAsUnexpressible = lockOnlyDeny || addressOnlyException;
        if (!refusedAsUnexpressible) {
          everyKindBothWays.add(rule(Set.of(kind), RulePath.literal("/workspace/probe"), decision));
        }
      }
    }
    return everyKindBothWays;
  }

  private static List<String> operationsIn(String profile) {
    List<String> operations = new ArrayList<>();
    Matcher matcher = CLAUSE_OPERATIONS.matcher(profile);
    while (matcher.find()) {
      operations.addAll(
          List.of(
              matcher.group(1)
                  .trim()
                  .split("\\s+")
          )
      );
    }
    return operations;
  }

  @Test
  void pinsNothingForTheDenyCarryingOnlyWildcardsAboveTheName() {
    FilesystemRule denyAtEveryDepth = rule(Set.of(AccessKind.READ), RulePath.glob("**/**/.env"), Decision.DENY);

    String profile = generate(List.of(denyAtEveryDepth));

    assertThat(profile.lines().filter(line -> line.contains("(vnode-type DIRECTORY)")).toList())
        .isEmpty();
  }

  @Test
  void derivesTheSameProfileWhicheverRunOfStarsTheCallerTyped() {
    FilesystemRule written = rule(Set.of(AccessKind.READ), RulePath.glob("/****/secret"), Decision.DENY);
    FilesystemRule canonical = rule(Set.of(AccessKind.READ), RulePath.glob("/**/secret"), Decision.DENY);

    assertThat(generate(List.of(written)))
        .isEqualTo(generate(List.of(canonical)));
  }

  @Test
  void emitsTheDenyClauseForTheRootLevelReadingOfTheLeadingRecursiveGlob() {
    FilesystemRule denyCredential = rule(Set.of(AccessKind.READ), RulePath.glob("/**/.ssh/id_rsa"), Decision.DENY);

    String profile = generate(List.of(denyCredential));

    assertThat(profile)
        .contains(denyClause(FILE_READ_OPERATION, "/**/.ssh/id_rsa"))
        .contains(denyClause(FILE_READ_OPERATION, "/.ssh/id_rsa"));
  }

  @Test
  void emitsTheContainerClauseForEveryShallowerReadingAndNotOnlyForTheWrittenPattern() {
    FilesystemRule denySecrets = rule(Set.of(AccessKind.READ), RulePath.glob("/**/**/sub/**"), Decision.DENY);

    String profile = generate(List.of(denySecrets));

    assertThat(profile)
        .contains(containerDenyClause(FILE_READ_OPERATION, "/**/**/sub"))
        .contains(containerDenyClause(FILE_READ_OPERATION, "/**/sub"))
        .contains(containerDenyClause(FILE_READ_OPERATION, "/sub"));
  }

  @Test
  void namesTheResolvedSpellingForAnExceptionReachedThroughLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("pub.txt"), "sample");
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule throughTheLink = new FilesystemRule(
        RulePath.literal(base.resolve("link/pub.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, "published sample"
    );

    assertThatThrownBy(() -> generate(List.of(throughTheLink)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE)
        .hasMessageContaining(real.resolve("pub.txt") + ". Look from outside the sandbox where the link")
        .hasMessageContaining("write that path only if it is the one you meant")
        .hasMessageNotContaining("pid 2")
        .hasMessageNotContaining("binds nothing over");
  }

  private static String generate(List<FilesystemRule> rules) {
    return SeatbeltProfiles.generate(rules, PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED);
  }

  private static String allowClause(String sbplOperation, String pattern) {
    return "(allow " + sbplOperation + " (regex #\"" + SeatbeltGlobTranslator.toRegex(RulePath.glob(pattern)) + "\"))";
  }

  private static String containerDenyClause(String sbplOperation, String pattern) {
    return "(deny " + sbplOperation + " (require-all (regex #\""
        + SeatbeltGlobTranslator.toRegex(RulePath.glob(pattern)) + "\") (vnode-type DIRECTORY)))";
  }

  private static String exceptionClause(String sbplOperation, String pattern) {
    return "(allow " + sbplOperation + " (require-all (regex #\""
        + SeatbeltGlobTranslator.toRegex(RulePath.glob(pattern))
        + "\") (require-not (vnode-type DIRECTORY))))";
  }

  private static String denyClause(String sbplOperation, String pattern) {
    return "(deny " + sbplOperation + " (regex #\"" + SeatbeltGlobTranslator.toRegex(RulePath.glob(pattern)) + "\"))";
  }

  private static FilesystemRule rule(Set<AccessKind> kinds, RulePath target, Decision decision) {
    return new FilesystemRule(target, kinds, decision, "test reason");
  }
}
