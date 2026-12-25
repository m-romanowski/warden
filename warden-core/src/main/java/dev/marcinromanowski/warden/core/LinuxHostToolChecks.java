package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

final class LinuxHostToolChecks {

  static final List<Path> HELPER_PATH_DIRECTORIES = List.of(Path.of("/usr/sbin"), Path.of("/usr/bin"), Path.of("/sbin"), Path.of("/bin"));

  private LinuxHostToolChecks() {
  }

  static CheckedLinuxHostTools check(LinuxHostTools tools, SandboxLaunchRequest request, HostToolFacts facts, int launchingUid,
      Path helper) {
    if (launchingUid == 0) {
      throw new SandboxEstablishmentException("warden runs as uid 0, and on Linux it launches only as an ordinary user, whose policy"
          + " the installed helper loads through sudo. Nothing was started");
    }
    HostToolCheck check = new HostToolCheck(facts);
    rootOnly(check.walk("sudo", tools.sudo(), launchingUid, HostToolContent.SETUID_ROOT_FILE));
    Path interpreter = interpreterOfTheInstalled(helper, check, launchingUid);
    rootOnly(check.walk("policy helper interpreter", interpreter, launchingUid, HostToolContent.ELF_FILE));
    for (Path directory : HELPER_PATH_DIRECTORIES) {
      rootOnly(check.walk("policy helper PATH directory", directory, launchingUid, HostToolContent.DIRECTORY));
    }
    return new CheckedLinuxHostTools(
        tools.sudo(),
        copiable(check, "bwrap", tools.bwrap(), tools, request, launchingUid),
        copiable(check, "socat", tools.socat(), tools, request, launchingUid),
        copiable(check, "sleep", tools.sleep(), tools, request, launchingUid),
        copiable(check, "shell", tools.shell(), tools, request, launchingUid)
    );
  }

  private static Path interpreterOfTheInstalled(Path helper, HostToolCheck check, int launchingUid) {
    try {
      rootOnly(check.walk("policy helper", helper, launchingUid, HostToolContent.SCRIPT));
      return check.interpreterOf("policy helper", helper);
    } catch (SandboxHostNotReadyException refused) {
      if (refused.reason() == SandboxHostNotReadyReason.HOST_TOOL_MISSING) {
        throw AppArmorSessionPolicy.notReady(new SetupProblem(SandboxHostNotReadyReason.NOT_INSTALLED, refused.path(),
            refused.getMessage()));
      }
      requireTheDirectoryOf(helper, check, launchingUid, refused);
      throw AppArmorSessionPolicy.notReady(new SetupProblem(SandboxHostNotReadyReason.INSTALLATION_ALTERED, refused.path(),
          refused.getMessage()));
    }
  }

  private static void requireTheDirectoryOf(Path helper, HostToolCheck check, int launchingUid, SandboxHostNotReadyException refused) {
    try {
      rootOnly(check.walk("policy helper directory", helper.getParent(), launchingUid, HostToolContent.DIRECTORY));
    } catch (SandboxHostNotReadyException _) {
      throw refused;
    }
  }

  private static CheckedHostTool copiable(HostToolCheck check, String name, Path given, LinuxHostTools tools, SandboxLaunchRequest request,
      int launchingUid) {
    Optional<String> sha256 = Optional.ofNullable(tools.copiedSha256()
        .get(name));
    HostToolCheck walking = sha256.isPresent() ? check.onAnyFileSystem() : check;
    WalkedHostTool walked = walking.walk(name, given, launchingUid, HostToolContent.ELF_FILE);
    if (walked.rootOnly()) {
      return new CheckedHostTool(name, given, sha256);
    }
    if (sha256.isEmpty()) {
      throw HostToolCheck.refused(name, given, walked.ownedByTheUser()
          .getFirst(), "passes through " + walked.ownedByTheUser()
          .getFirst() + ", which the launching uid " + launchingUid + " owns, and no sha256 was given for it, so a payload of any"
          + " session that can write there could replace what warden runs. Install it where only root can write, or give its sha256");
    }
    for (Path hop : walked.hops()) {
      Optional<String> grant = WriteGrants.covering(request, hop, true);
      if (grant.isPresent()) {
        throw new SandboxEstablishmentException(HostToolCheck.refusal(name, given, "passes through " + hop + ", which " + grant.get()
            + " lets the payload write"));
      }
    }
    return new CheckedHostTool(name, given, sha256);
  }

  private static WalkedHostTool rootOnly(WalkedHostTool walked) {
    if (!walked.rootOnly()) {
      throw HostToolCheck.refused(walked.tool(), walked.given(), walked.ownedByTheUser()
          .getFirst(), "passes through " + walked.ownedByTheUser()
          .getFirst() + ", which the launching user owns, and this tool runs as root or decides what does, so only a root-owned path is"
          + " taken");
    }
    return walked;
  }
}
