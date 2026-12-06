package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

final class SessionSocketOtherJvmMain {

  private SessionSocketOtherJvmMain() {
  }

  public static void main(String[] args) throws Exception {
    String mode = args[0];
    final Path root = Path.of(args[1]);
    Path probe = Path.of(args[2]);
    final String grant = args[3];
    List<String> command = new ArrayList<>(List.of(SessionSocketCrossJvmEnforcementTest.PYTHON, "-I", probe.toString()));
    for (int index = 4; index < args.length; index++) {
      command.add(args[index]);
    }
    if (mode.equals("hold")) {
      command = List.of(SessionSocketCrossJvmEnforcementTest.PYTHON, "-I", "-c",
          "import os,time\nprint(os.environ['WARDEN_SOCKET_DIR'],flush=True)\ntime.sleep(120)");
    }
    System.out.println("JVM tmpdir=" + System.getProperty("java.io.tmpdir") + " TMPDIR-set="
        + (System.getenv("TMPDIR") != null));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolve("other-jvm-child.log")
            .toFile());
    SessionSocketCrossJvmEnforcementTest.minimalRules(root, probe)
        .forEach(builder::filesystemRule);
    Path sourceFile = root.resolve("source.txt");
    if (Files.isRegularFile(sourceFile)) {
      Path source = Path.of(Files.readString(sourceFile));
      builder.filesystemRule(FilesystemRule.allow(RulePath.tree(source), "source outside the protected parent",
          AccessKind.READ, AccessKind.WRITE));
      builder.filesystemRule(FilesystemRule.allow(RulePath.literal(source.getParent()), "source traversal", AccessKind.READ));
    }
    grantRules(grant)
        .forEach(builder::filesystemRule);
    if (grant.startsWith("T-deny-exceptions-on-victim")) {
      for (String line : Files.readAllLines(root.resolve("exceptions.txt"))) {
        if (!line.isBlank()) {
          builder.filesystemRule(FilesystemRule.exception(RulePath.literal(line.strip()), "except victim entry",
              AccessKind.READ, AccessKind.WRITE));
        }
      }
    }
    OsSandboxedProcessLauncher launcher = grant.endsWith("-candidate")
        ? MacOsLaunchers.of(_ -> {}, MacOsUserTemporaryDirectory.path(), SessionSocketOtherJvmMain::leafDeny)
        : new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    try (SandboxedProcess process = launcher.launch(builder.build())) {
      System.out.println("PAYLOAD " + process.pid());
      if (mode.equals("hold")) {
        System.out.flush();
        Thread.sleep(120_000);
      }
      boolean ended = process.waitFor(Duration.ofSeconds(150));
      System.out.println("ENDED " + ended);
    }
    System.out.println("CHILD-LOG " + Files.readString(root.resolve("other-jvm-child.log"))
        .strip()
        .replace("\n", "\nCHILD-LOG "));
  }

  static String leafDeny(String profile) {
    java.util.regex.Matcher matcher = java.util.regex.Pattern.compile(
            "\\(allow file-read\\* file-write\\* \\(subpath (\"[^\"]*/ws-[^\"]*\")\\)\\)")
        .matcher(profile);
    if (!matcher.find()) {
      throw new IllegalStateException("no session directory grant in profile");
    }
    String directory = matcher.group(1);
    String parent = directory.substring(0, directory.lastIndexOf('/')) + "\"";
    String clause = "(deny file-write-create file-write-unlink (require-all (subpath " + parent
        + ") (require-not (subpath " + directory + "))))\n";
    System.out.println("CANDIDATE " + clause.strip());
    return profile + clause;
  }

  static List<FilesystemRule> grantRules(String grant) {
    Path temporary = MacOsUserTemporaryDirectory.path();
    Path parent = temporary.resolve(LauncherSessionDirectory.NAME);
    return switch (grant) {
      case "none" -> List.of();
      case "T" -> List.of(FilesystemRule.allow(RulePath.tree(temporary), "grant T", AccessKind.READ, AccessKind.WRITE));
      case "P" -> List.of(FilesystemRule.allow(RulePath.tree(parent), "grant P", AccessKind.READ, AccessKind.WRITE),
          FilesystemRule.allow(RulePath.literal(temporary), "list T", AccessKind.READ));
      case "T-deny-P-exception" -> List.of(
          FilesystemRule.allow(RulePath.tree(temporary), "grant T", AccessKind.READ, AccessKind.WRITE),
          FilesystemRule.deny(RulePath.tree(temporary), "deny T", AccessKind.WRITE),
          FilesystemRule.exception(RulePath.literal(parent), "except P", AccessKind.READ, AccessKind.WRITE));
      case "T-deny-exceptions-on-victim", "T-deny-exceptions-on-victim-candidate" -> List.of(
          FilesystemRule.allow(RulePath.tree(temporary), "grant T", AccessKind.READ, AccessKind.WRITE),
          FilesystemRule.deny(RulePath.tree(temporary), "deny T", AccessKind.WRITE),
          FilesystemRule.exception(RulePath.literal(parent), "except P", AccessKind.READ, AccessKind.WRITE));
      case "T-parent" -> List.of(FilesystemRule.allow(RulePath.tree(temporary.getParent()), "grant T parent",
          AccessKind.READ, AccessKind.WRITE));
      case "private-tmp" -> List.of(FilesystemRule.allow(RulePath.tree("/private/tmp"), "grant tmp", AccessKind.READ,
          AccessKind.WRITE), FilesystemRule.allow(RulePath.tree(parent), "read P", AccessKind.READ));
      case "jvm-tmpdir" -> List.of(FilesystemRule.allow(RulePath.tree(Path.of(System.getProperty("java.io.tmpdir"))),
          "grant java.io.tmpdir", AccessKind.READ, AccessKind.WRITE), FilesystemRule.allow(RulePath.tree(parent),
          "read P", AccessKind.READ));
      case "env-tmpdir" -> List.of(FilesystemRule.allow(RulePath.tree(Path.of(System.getenv("TMPDIR"))),
          "grant TMPDIR", AccessKind.READ, AccessKind.WRITE), FilesystemRule.allow(RulePath.tree(parent),
          "read P", AccessKind.READ));
      default -> throw new IllegalArgumentException(grant);
    };
  }
}
