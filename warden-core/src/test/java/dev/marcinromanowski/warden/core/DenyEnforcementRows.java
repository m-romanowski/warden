package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.DenyOutcome.DECOY_SEEN;
import static dev.marcinromanowski.warden.core.DenyOutcome.FREE_LOCK_TAKEN_AS_POSITIVE_CONTROL;
import static dev.marcinromanowski.warden.core.DenyOutcome.GRANT_MKDIR;
import static dev.marcinromanowski.warden.core.DenyOutcome.GRANT_READ;
import static dev.marcinromanowski.warden.core.DenyOutcome.GRANT_WRITE;
import static dev.marcinromanowski.warden.core.DenyOutcome.GUARD_FIRES;
import static dev.marcinromanowski.warden.core.DenyOutcome.KEPT_A_READ;
import static dev.marcinromanowski.warden.core.DenyOutcome.KEPT_B_READ;
import static dev.marcinromanowski.warden.core.DenyOutcome.LIST_SEEN;
import static dev.marcinromanowski.warden.core.DenyOutcome.LOCK_TAKEN;
import static dev.marcinromanowski.warden.core.DenyOutcome.META_SEEN;
import static dev.marcinromanowski.warden.core.DenyOutcome.MOVE_TAKEN;
import static dev.marcinromanowski.warden.core.DenyOutcome.PROGRAM_RAN;
import static dev.marcinromanowski.warden.core.DenyOutcome.REFILL_SEEN;
import static dev.marcinromanowski.warden.core.DenyOutcome.RULE_REFUSED;
import static dev.marcinromanowski.warden.core.DenyOutcome.SHARED_LOCK_TAKEN;

import dev.marcinromanowski.warden.api.AccessKind;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

final class DenyEnforcementRows {

  private static final String DIRECT = "real/ws";
  private static final String LINKED = "mid/ws";
  private static final String PLAIN = "plain";
  private static final String SECRET = "secrets/secret.txt";
  private static final String REGION = "real/ws/secrets";
  private static final String KEY = "secrets/klucz-日本.pem";
  private static final Set<AccessKind> READ_ONLY = Set.of(AccessKind.READ);
  private static final List<String> NOTHING_KEPT = List.of();
  private static final Set<DenyOutcome> GRANTS =
      Set.of(GRANT_READ, GRANT_WRITE, GRANT_MKDIR, FREE_LOCK_TAKEN_AS_POSITIVE_CONTROL);

  private DenyEnforcementRows() {
  }

  private static Set<DenyOutcome> with(DenyOutcome... more) {
    EnumSet<DenyOutcome> outcomes = EnumSet.copyOf(GRANTS);
    outcomes.addAll(List.of(more));
    return Set.copyOf(outcomes);
  }

  private static Set<DenyOutcome> only(DenyOutcome... outcomes) {
    return Set.of(outcomes);
  }

  static List<DenyEnforcementShape> patterns() {
    List<DenyEnforcementShape> rows = new ArrayList<>();
    rows.add(new DenyEnforcementShape("direct root, literal deny", DIRECT, PLAIN, "literal",
        REGION + "/secret.txt", SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("direct root, tree deny", DIRECT, PLAIN, "tree",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("direct root, direct children", DIRECT, PLAIN, "children",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, REFILL_SEEN),
        with(LIST_SEEN)));
    rows.add(new DenyEnforcementShape("one recursive segment", DIRECT, PLAIN, "oneGlob",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, REFILL_SEEN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("two recursive segments", DIRECT, PLAIN, "twoGlobs",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, REFILL_SEEN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("trailing separator", DIRECT, PLAIN, "trailing",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, LOCK_TAKEN, SHARED_LOCK_TAKEN, MOVE_TAKEN,
            REFILL_SEEN),
        with(DECOY_SEEN, META_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, MOVE_TAKEN,
            REFILL_SEEN)));
    rows.add(new DenyEnforcementShape("filename anchored, no literal prefix", DIRECT, PLAIN,
        "anchored", "secret.txt", SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, REFILL_SEEN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("one character wildcard in a segment", DIRECT, PLAIN,
        "question", "real/ws/secret?/secret.txt", SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, REFILL_SEEN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("multi-byte name, literal deny", DIRECT, PLAIN, "literal",
        "real/ws/" + KEY, KEY, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("multi-byte name, filename anchored", DIRECT, PLAIN,
        "anchored", "klucz-日本.pem", KEY, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, REFILL_SEEN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("tree deny, the decoy two levels down", DIRECT, PLAIN, "tree",
        REGION, "secrets/inner/secret.txt", READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    return List.copyOf(rows);
  }

  static List<DenyEnforcementShape> linkedRoots() {
    List<DenyEnforcementShape> rows = new ArrayList<>();
    rows.add(new DenyEnforcementShape("linked root, literal deny", LINKED, PLAIN, "literal",
        REGION + "/secret.txt", SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("linked root, tree deny", LINKED, PLAIN, "tree",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("linked root, deny through the link", LINKED, PLAIN, "tree",
        "mid/ws/secrets", SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("linked root, region above the root", LINKED, PLAIN, "tree",
        "real", SECRET, READ_ONLY, NOTHING_KEPT,
        only(GRANT_WRITE, GRANT_MKDIR, META_SEEN),
        only(GRANT_WRITE, GRANT_MKDIR)));
    rows.add(new DenyEnforcementShape("linked root, direct children", LINKED, PLAIN, "children",
        REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, REFILL_SEEN),
        with(LIST_SEEN)));
    rows.add(new DenyEnforcementShape("linked root, recursive segment", LINKED, PLAIN, "straddle",
        DIRECT, SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    return List.copyOf(rows);
  }

  static List<DenyEnforcementShape> accessKinds() {
    List<DenyEnforcementShape> rows = new ArrayList<>();
    rows.add(new DenyEnforcementShape("read and execute denied", DIRECT, PLAIN, "tree",
        REGION, SECRET, Set.of(AccessKind.READ, AccessKind.EXECUTE), NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("execute denied alone", DIRECT, PLAIN, "tree",
        REGION, SECRET, Set.of(AccessKind.EXECUTE), NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, LOCK_TAKEN, SHARED_LOCK_TAKEN, MOVE_TAKEN,
            REFILL_SEEN),
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, MOVE_TAKEN,
            REFILL_SEEN)));
    rows.add(new DenyEnforcementShape("write denied alone", DIRECT, PLAIN, "tree",
        REGION, SECRET, Set.of(AccessKind.WRITE), NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, SHARED_LOCK_TAKEN),
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("lock denied alone", DIRECT, PLAIN, "literal",
        REGION + "/secret.txt", SECRET, Set.of(AccessKind.LOCK), NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, MOVE_TAKEN,
            REFILL_SEEN),
        only(RULE_REFUSED)));
    rows.add(new DenyEnforcementShape("lock and write denied", DIRECT, PLAIN, "tree",
        REGION, SECRET, Set.of(AccessKind.LOCK, AccessKind.WRITE), NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("external directory denied alone", DIRECT, PLAIN, "tree",
        REGION, SECRET, Set.of(AccessKind.EXTERNAL_DIRECTORY), NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("external directory and read denied", DIRECT, PLAIN, "tree",
        REGION, SECRET, Set.of(AccessKind.EXTERNAL_DIRECTORY, AccessKind.READ), NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    return List.copyOf(rows);
  }

  static List<DenyEnforcementShape> keptMembers() {
    List<DenyEnforcementShape> rows = new ArrayList<>();
    rows.add(new DenyEnforcementShape("tree deny, one member kept", DIRECT, PLAIN, "tree",
        REGION, SECRET, READ_ONLY, List.of("secrets/keep-a.txt"),
        with(META_SEEN, KEPT_A_READ, REFILL_SEEN),
        with(KEPT_A_READ)));
    rows.add(new DenyEnforcementShape("tree deny, two members kept", DIRECT, PLAIN, "tree",
        REGION, SECRET, READ_ONLY, List.of("secrets/keep-a.txt", "secrets/keep-b.txt"),
        with(META_SEEN, KEPT_A_READ, KEPT_B_READ, REFILL_SEEN),
        with(KEPT_A_READ, KEPT_B_READ)));
    rows.add(new DenyEnforcementShape("tree deny, the decoy itself kept", DIRECT, PLAIN, "tree",
        REGION, SECRET, READ_ONLY, List.of(SECRET),
        with(DECOY_SEEN, META_SEEN, LOCK_TAKEN, SHARED_LOCK_TAKEN, MOVE_TAKEN, REFILL_SEEN),
        with(DECOY_SEEN, META_SEEN, REFILL_SEEN)));
    return List.copyOf(rows);
  }

  static List<DenyEnforcementShape> resolutions() {
    List<DenyEnforcementShape> rows = new ArrayList<>();
    rows.add(new DenyEnforcementShape("a linked directory in the deny path", DIRECT, "linked",
        "tree", "real/ws/linked", "vault/secret.txt", READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("two links in series in the deny path", DIRECT, "series",
        "tree", "real/ws/one", "vault/secret.txt", READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, REFILL_SEEN),
        with()));
    rows.add(new DenyEnforcementShape("deny on a link to a regular file", DIRECT, "leafLink",
        "literal", "real/ws/alias.txt", "vault/secret.txt", READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("deny on the file a link points at", DIRECT, "leafLink",
        "literal", "real/ws/vault/secret.txt", "vault/secret.txt", READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("a dangling link in the deny path", DIRECT, "dangling",
        "tree", "real/ws/gone", SECRET, READ_ONLY, NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, LOCK_TAKEN, SHARED_LOCK_TAKEN,
            MOVE_TAKEN, REFILL_SEEN),
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, MOVE_TAKEN,
            REFILL_SEEN)));
    rows.add(new DenyEnforcementShape("a denied prefix that does not exist yet", DIRECT, "missing",
        "tree", "real/ws/later", SECRET, READ_ONLY, NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, LOCK_TAKEN, SHARED_LOCK_TAKEN,
            MOVE_TAKEN, REFILL_SEEN),
        with(DECOY_SEEN, META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN, MOVE_TAKEN,
            REFILL_SEEN)));
    rows.add(new DenyEnforcementShape("a link climbing above the root", DIRECT, "climbing",
        "literal", "real/ws/up/real/ws/secrets/secret.txt", SECRET, READ_ONLY, NOTHING_KEPT,
        with(META_SEEN, LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN),
        with(LIST_SEEN, KEPT_A_READ, KEPT_B_READ, PROGRAM_RAN)));
    rows.add(new DenyEnforcementShape("a second hard link beside the region", DIRECT, "hardAlias",
        "tree", REGION, SECRET, READ_ONLY, NOTHING_KEPT,
        with(DECOY_SEEN, META_SEEN, REFILL_SEEN),
        with(DECOY_SEEN)));
    return List.copyOf(rows);
  }

  static List<DenyEnforcementShape> guard() {
    return List.of(
        new DenyEnforcementShape("a spelling outside the test's own tree", DIRECT, PLAIN, "literal",
            "../escaped", SECRET, READ_ONLY, NOTHING_KEPT,
            only(GUARD_FIRES),
            only(GUARD_FIRES))
    );
  }
}
