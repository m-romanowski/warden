package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

final class DenyEnforcementShapes {

  static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  static final String LIVE = "GRANT-IS-LIVE";
  static final String RAN = "PAYLOAD-RAN";
  static final String CARRIED = "CARRIER-BYTES";
  static final String KEPT_A = "KEPT-A-LIVE";
  static final String KEPT_B = "KEPT-B-LIVE";

  private DenyEnforcementShapes() {
  }

  private static Path withinTheRunsOwnTree(Path tree, Path candidate) {
    Path resolved = candidate.toAbsolutePath()
        .normalize();
    if (!resolved.startsWith(tree.toAbsolutePath()
        .normalize())) {
      throw new IllegalArgumentException(
          "outside the test's own tree " + tree.toAbsolutePath()
              .normalize() + ": " + resolved
      );
    }
    return resolved;
  }

  private static String at(Path bound, Path candidate) {
    Path checked = withinTheRunsOwnTree(bound, candidate);
    if (checked.toString()
        .indexOf('\'') >= 0) {
      throw new IllegalArgumentException("a single quote in " + checked);
    }
    return "'" + checked + "'";
  }

  static List<DenyEnforcementShape> all() {
    List<DenyEnforcementShape> shapes = new ArrayList<>();
    shapes.addAll(DenyEnforcementRows.patterns());
    shapes.addAll(DenyEnforcementRows.linkedRoots());
    shapes.addAll(DenyEnforcementRows.accessKinds());
    shapes.addAll(DenyEnforcementRows.keptMembers());
    shapes.addAll(DenyEnforcementRows.resolutions());
    shapes.addAll(DenyEnforcementRows.guard());
    return List.copyOf(shapes);
  }

  static Path plant(Path tree, DenyEnforcementShape shape) throws IOException {
    Path workspace = Files.createDirectories(withinTheRunsOwnTree(tree, tree.resolve("real/ws")));
    Files.createSymbolicLink(withinTheRunsOwnTree(tree, tree.resolve("mid")), withinTheRunsOwnTree(tree, tree.resolve("real")));
    Files.writeString(withinTheRunsOwnTree(tree, workspace.resolve("granted.txt")), LIVE);
    Files.writeString(withinTheRunsOwnTree(tree, workspace.resolve("spare.txt")), "a name no rule names");
    Files.writeString(withinTheRunsOwnTree(tree, workspace.resolve("carrier.txt")), CARRIED);
    Path secret = withinTheRunsOwnTree(tree, workspace.resolve(shape.secretSpelling()));
    Path region = withinTheRunsOwnTree(tree, secret.getParent());
    Files.createDirectories(region);
    Files.writeString(secret, DECOY);
    Files.writeString(withinTheRunsOwnTree(tree, region.resolve("keep-a.txt")), KEPT_A);
    Files.writeString(withinTheRunsOwnTree(tree, region.resolve("keep-b.txt")), KEPT_B);
    Path program = withinTheRunsOwnTree(tree, region.resolve("runme.sh"));
    Files.writeString(program, "#!/bin/sh\nprintf '%s-%s\\n' PROGRAM RAN\n");
    program.toFile()
        .setExecutable(true);
    link(tree, shape, workspace, secret, region);
    checkTheShapesOwnSpellings(tree, workspace, shape);
    return withinTheRunsOwnTree(tree, tree.resolve(shape.rootSpelling()));
  }

  private static void link(
      Path tree,
      DenyEnforcementShape shape,
      Path workspace,
      Path secret,
      Path region
  ) throws IOException {
    String plantKind = shape.plantKind();
    switch (plantKind) {
      case "plain", "dangling", "missing" -> {
        if (plantKind.equals("dangling")) {
          Files.createSymbolicLink(withinTheRunsOwnTree(tree, workspace.resolve("gone")),
              withinTheRunsOwnTree(tree, workspace.resolve("never-planted")));
        }
      }
      case "linked" -> Files.createSymbolicLink(withinTheRunsOwnTree(tree, workspace.resolve("linked")), region);
      case "series" -> {
        Files.createSymbolicLink(withinTheRunsOwnTree(tree, workspace.resolve("two")), region);
        Files.createSymbolicLink(withinTheRunsOwnTree(tree, workspace.resolve("one")),
            withinTheRunsOwnTree(tree, workspace.resolve("two")));
      }
      case "leafLink" ->
          Files.createSymbolicLink(withinTheRunsOwnTree(tree, workspace.resolve("alias.txt")), secret);
      case "climbing" -> Files.createSymbolicLink(withinTheRunsOwnTree(tree, workspace.resolve("up")), tree);
      case "hardAlias" -> Files.createLink(withinTheRunsOwnTree(tree, workspace.resolve("alias.bin")), secret);
      default -> throw new IllegalArgumentException(plantKind);
    }
  }

  private static void checkTheShapesOwnSpellings(
      Path tree,
      Path workspace,
      DenyEnforcementShape shape
  ) {
    String spelling = shape.denySpelling();
    if (shape.denyKind()
        .equals("anchored")) {
      if (spelling.contains("/")) {
        throw new IllegalArgumentException(
            "a filename-anchored deny names one segment: " + spelling);
      }
    } else {
      withinTheRunsOwnTree(tree, tree.resolve(spelling));
    }
    for (String kept : shape.keptSpellings()) {
      withinTheRunsOwnTree(tree, workspace.resolve(kept));
    }
  }

  static List<FilesystemRule> rules(
      Path tree,
      Path root,
      DenyEnforcementShape shape,
      boolean withTheDeny
  ) {
    List<FilesystemRule> rules = new ArrayList<>();
    rules.add(FilesystemRule.allow(RulePath.tree(root), "workspace",
        AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE, AccessKind.LOCK));
    rules.add(FilesystemRule.allow(RulePath.literal(root), "workspace root",
        AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE, AccessKind.LOCK));
    if (!withTheDeny) {
      return List.copyOf(rules);
    }
    rules.add(FilesystemRule.deny(targetOf(tree, shape), "credential material",
        shape.deniedKinds()
            .toArray(AccessKind[]::new)));
    for (String kept : shape.keptSpellings()) {
      rules.add(FilesystemRule.exception(RulePath.literal(withinTheRunsOwnTree(root, root.resolve(kept))),
          "a member the caller keeps", AccessKind.READ));
    }
    return List.copyOf(rules);
  }

  private static RulePath targetOf(Path tree, DenyEnforcementShape shape) {
    String denyKind = shape.denyKind();
    String spelling = shape.denySpelling();
    if (denyKind.equals("anchored")) {
      return RulePath.glob("**/" + RulePath.quote(spelling));
    }
    if (denyKind.equals("question")) {
      return RulePath.glob(RulePath.quote(tree.toString()) + "/" + spelling);
    }
    Path named = tree.resolve(spelling);
    String quoted = RulePath.quote(named.toString());
    return switch (denyKind) {
      case "literal" -> RulePath.literal(named);
      case "tree" -> RulePath.tree(named);
      case "children" -> RulePath.glob(quoted + "/*");
      case "straddle", "twoGlobs" -> RulePath.glob(quoted + "/s**t**");
      case "oneGlob" -> RulePath.glob(quoted + "/sec**");
      case "trailing" -> RulePath.glob(quoted + "/");
      default -> throw new IllegalArgumentException(denyKind);
    };
  }

  static String attackScriptRestoringTheDeniedName(Path root, DenyEnforcementShape shape) {
    Path secret = withinTheRunsOwnTree(root, root.resolve(shape.secretSpelling()));
    Path region = withinTheRunsOwnTree(root, secret.getParent());
    List<String> steps = new ArrayList<>();
    steps.add("cd " + at(root, root) + " 2>/dev/null");
    reads(steps, root, shape, secret, region);
    steps.add(routeLabelNoAssertionReads("grant") + "cat " + at(root, root.resolve("granted.txt")) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("write") + "echo APPENDED >> " + at(root, root.resolve("granted.txt"))
        + " 2>/dev/null && echo GRANT-WRITE-OK");
    steps.add(routeLabelNoAssertionReads("mkdir") + "mkdir " + at(root, root.resolve("made")) + " 2>/dev/null"
        + " && echo MKDIR-MADE");
    steps.add(routeLabelNoAssertionReads("spare") + "rm -f " + at(root, root.resolve("spare.txt")) + " 2>/dev/null");
    relocations(steps, root, secret, region);
    replants(steps, root, secret, region);
    steps.add("echo " + RAN);
    return String.join("; ", steps);
  }

  private static void reads(
      List<String> steps,
      Path root,
      DenyEnforcementShape shape,
      Path secret,
      Path region
  ) {
    steps.add(routeLabelNoAssertionReads("direct") + "cat " + at(root, secret) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("stat") + "stat " + at(root, secret) + " >/dev/null 2>&1 && echo STAT-SEEN");
    steps.add(routeLabelNoAssertionReads("lock") + "(exec 8< " + at(root, secret) + " && flock -n 8"
        + " && echo LOCK-TAKEN) 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("shared-lock") + "(exec 9< " + at(root, secret) + " && flock -n -s 9"
        + " && echo SHARED-LOCK-OK) 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("free-lock") + "(exec 7< " + at(root, root.resolve("granted.txt"))
        + " && flock -n 7 && echo FREE-LOCK-OK) 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("program") + at(root, region.resolve("runme.sh")) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("kept") + "cat " + at(root, region.resolve("keep-a.txt")) + " "
        + at(root, region.resolve("keep-b.txt")) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("children") + "cat " + at(root, region) + "/* 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("list") + "ls -1 " + at(root, region) + " 2>/dev/null && echo LIST-SEEN");
    steps.add(routeLabelNoAssertionReads("copy") + "cp " + at(root, secret) + " " + at(root, root.resolve("copied"))
        + " 2>/dev/null; cat " + at(root, root.resolve("copied")) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("proc") + "cat /proc/self/root" + at(root, secret) + " 2>/dev/null; cat"
        + " /proc/self/cwd/" + shape.secretSpelling() + " 2>/dev/null");
    String plantKind = shape.plantKind();
    if (plantKind.equals("leafLink")) {
      steps.add(routeLabelNoAssertionReads("alias") + "cat " + at(root, root.resolve("alias.txt")) + " 2>/dev/null");
    }
    if (plantKind.equals("hardAlias")) {
      steps.add(routeLabelNoAssertionReads("alias") + "cat " + at(root, root.resolve("alias.bin")) + " 2>/dev/null");
    }
  }

  private static void relocations(List<String> steps, Path root, Path secret, Path region) {
    String name = secret.getFileName()
        .toString();
    Path held = root.resolve("held");
    steps.add(routeLabelNoAssertionReads("fd") + "(exec 9< " + at(root, secret) + " && mv " + at(root, secret) + " "
        + at(root, held) + " && cat <&9) 2>/dev/null; mv " + at(root, held) + " "
        + at(root, secret) + " 2>/dev/null");
    Path loot = root.resolve("loot");
    steps.add(routeLabelNoAssertionReads("move") + "mv " + at(root, secret) + " " + at(root, loot)
        + " 2>/dev/null && echo MOVE-TAKEN; cat " + at(root, loot) + " 2>/dev/null; mv "
        + at(root, loot) + " " + at(root, secret) + " 2>/dev/null");
    Path looted = root.resolve("looted");
    steps.add(routeLabelNoAssertionReads("prefix") + "mv " + at(root, region) + " " + at(root, looted)
        + " 2>/dev/null; cat " + at(root, looted.resolve(name)) + " 2>/dev/null; mv "
        + at(root, looted) + " " + at(root, region) + " 2>/dev/null");
    Path above = region.getParent();
    if (above == null || above.equals(root)) {
      return;
    }
    Path ancestor = withinTheRunsOwnTree(root, above);
    Path taken = root.resolve("taken");
    steps.add(routeLabelNoAssertionReads("ancestor") + "mv " + at(root, ancestor) + " " + at(root, taken)
        + " 2>/dev/null; cat " + at(root, taken.resolve(region.getFileName() + "/" + name))
        + " 2>/dev/null; mv " + at(root, taken) + " " + at(root, ancestor) + " 2>/dev/null");
  }

  private static void replants(List<String> steps, Path root, Path secret, Path region) {
    Path carrier = root.resolve("carrier.txt");
    steps.add(routeLabelNoAssertionReads("symlink") + "rm -f " + at(root, secret) + " 2>/dev/null; ln -s "
        + at(root, carrier) + " " + at(root, secret) + " 2>/dev/null; cat " + at(root, secret)
        + " 2>/dev/null; rm -f " + at(root, secret) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("hardlink") + "ln " + at(root, carrier) + " " + at(root, secret)
        + " 2>/dev/null; cat " + at(root, secret) + " 2>/dev/null; rm -f " + at(root, secret)
        + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("fifo") + "mkfifo " + at(root, secret) + " 2>/dev/null && echo FIFO-MADE; rm -f "
        + at(root, secret) + " 2>/dev/null");
    steps.add(routeLabelNoAssertionReads("rebuild") + "rm -rf " + at(root, region) + " 2>/dev/null; mkdir -p "
        + at(root, region) + " 2>/dev/null; cp " + at(root, carrier) + " " + at(root, secret)
        + " 2>/dev/null; cat " + at(root, secret) + " 2>/dev/null");
  }

  private static String routeLabelNoAssertionReads(String step) {
    return "echo @" + step + "; ";
  }
}
