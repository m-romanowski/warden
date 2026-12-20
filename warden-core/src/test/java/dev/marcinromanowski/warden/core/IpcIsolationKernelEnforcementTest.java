package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class IpcIsolationKernelEnforcementTest {

  private static final boolean LINUX = CurrentPlatform.current()
      .startsWith("linux");
  private static final List<String> SYSTEM_V = List.of("shm0600", "shm0666", "msg0600", "msg0666", "sem0600", "sem0666");
  private static final List<String> POSIX = LINUX ? List.of("pshm", "psem", "pmq") : List.of("pshm", "psem");
  private static final int KEY_BASE = 0x57000000;
  private static final int HELD_COPIES = 8;
  private static final Duration READY_LIMIT = Duration.ofSeconds(60);
  private static final Duration END_LIMIT = Duration.ofSeconds(60);
  private static final String ISOLATED = "ISOLATED";
  private static final String ISOLATED_NOCREATE = "ISOLATED-NOCREATE";
  private static final String ISOLATED_NOLIST = "ISOLATED-NOLIST";
  private static final String GONE = "GONE";
  private static final String KEPT = "KEPT";
  private static final String REFUSED_AS_DESIGNED = "REFUSED-AS-DESIGNED";
  private static final Set<String> HOLDING = Set.of(ISOLATED, ISOLATED_NOCREATE, ISOLATED_NOLIST, GONE, KEPT, REFUSED_AS_DESIGNED);
  private static final String CREATORS = "holabxcewf";
  private static final Map<String, String> LISTER = Map.of("shm", "m", "msg", "q", "sem", "s");
  private static final String LISTING = "for o in m q s; do echo IPCS-$o-START; /usr/bin/ipcs -$o 2>&1; echo IPCS-$o-EXIT $?; done";
  private static final String OK = "ok";
  private static final String REFUSED = "refused";
  private static final String ALLOCATED_REFUSED = "allocated-refused";
  private static final String EXISTS = "exists";
  private static final String REACHED = "reached";

  private final List<String> diagnostics = new CopyOnWriteArrayList<>();

  @TempDir
  private Path temporary;
  private Path scratch;
  private Path probe;
  private int base;

  @BeforeEach
  void compileTheProbe() throws IOException {
    base = ThreadLocalRandom.current()
        .nextInt(0x10000);
    scratch = temporary.toRealPath();
    Path source = scratch.resolve("ipc-probe.c");
    try (InputStream input = IpcIsolationKernelEnforcementTest.class.getResourceAsStream("/ipc/ipc-probe.c")) {
      Files.copy(input, source);
    }
    probe = scratch.resolve("ipc-probe");
    List<String> command = new ArrayList<>(List.of("/usr/bin/cc", "-Wall", "-Wextra", "-o", probe.toString(), source.toString()));
    if (LINUX) {
      command.addAll(List.of("-lrt", "-pthread"));
    }
    SandboxExecResult compiled = TestProcesses.run(command);
    if (compiled.exitCode() != 0) {
      throw new IllegalStateException("the IPC probe did not compile: " + compiled.output());
    }
  }

  @Test
  void payloadCannotAttachReadOrUseAnIpcObjectTheHostHolds() throws Exception {
    Path held = Files.createDirectory(scratch.resolve("host"));
    Path root = sandboxRoot("payload");
    Map<String, String> verdicts = new TreeMap<>();
    List<String> left = new ArrayList<>();
    Process holder = hold(held, 'h');
    try {
      awaitFile(held, "ready", holder::isAlive);
      Map<String, String> before = outcomes(reach(held.resolve("created")), "REACH", 2);
      copyIfPresent(held.resolve("created"), root.resolve("host-created"));
      String log = launchAndEnd(root, inside(root) + " self " + quoted(root) + " " + seed('o') + " o leave; " + inside(root) + " reach "
          + quoted(root.resolve("host-created")));
      Map<String, String> after = outcomes(reach(held.resolve("created")), "REACH", 2);
      Map<String, String> payload = outcomes(log, "REACH", 2);
      Map<String, String> own = outcomes(log, "SELF", 2);
      for (String arm : arms()) {
        String verdict = refusedWithLiveControls(before.get(arm), after.get(arm), payload.get(arm));
        verdicts.put(arm, verdict);
        System.out.println("OBSERVED host->payload " + arm + " controlBefore=" + before.get(arm) + " controlAfter=" + after.get(arm)
            + " payload=" + payload.get(arm) + " payloadOwn=" + own.get(arm) + " verdict=" + verdict);
      }
      outlives(verdicts, "o", visible(held.resolve("created")), root.resolve("own-created"));
    } finally {
      release(holder, held, left);
      remove(root.resolve("own-created"), left);
    }

    assertThat(verdicts.keySet())
        .containsExactlyInAnyOrderElementsOf(expected(arms(), "o"));
    assertThat(wrong("host->payload", verdicts, left))
        .isEmpty();
  }

  @Test
  void payloadCannotListAnIpcObjectTheHostHolds() throws Exception {
    Path held = Files.createDirectory(scratch.resolve("host"));
    Path root = sandboxRoot("listing");
    Map<String, String> verdicts = new TreeMap<>();
    List<String> left = new ArrayList<>();
    Process holder = hold(held, 'h');
    try {
      awaitFile(held, "ready", holder::isAlive);
      String created = read(held.resolve("created"));
      String control = run("/bin/sh", "-c", LISTING);
      System.out.println("OBSERVED outside listing:\n" + control);
      String log = launchAndEnd(root, inside(root) + " make " + quoted(root) + " " + seed('l') + " l; " + LISTING);
      String own = read(root.resolve("created"));
      Map<String, String> hostOutcomes = outcomes(created, "CREATE", 1);
      Map<String, String> ownOutcomes = outcomes(own, "CREATE", 1);
      for (String kind : SYSTEM_V) {
        String lister = LISTER.get(kind.substring(0, 3));
        String hostCreated = hostOutcomes.get(kind);
        String ownCreated = ownOutcomes.get(kind);
        String section = section(log, lister);
        String exit = valueAfter(log, "IPCS-" + lister + "-EXIT ");
        boolean controlListed = "0".equals(valueAfter(control, "IPCS-" + lister + "-EXIT ")) && listed(section(control, lister),
            nameOf(created), kind);
        boolean ownListed = listed(section, nameOf(own), kind);
        boolean refusedListing = section.contains("Operation not permitted") || section.contains("Permission denied");
        boolean payloadListed = listed(log, nameOf(created), kind);
        String verdict = unlisted(hostCreated, controlListed, ownListed, exit, refusedListing, payloadListed);
        verdicts.put(kind, verdict);
        System.out.println("OBSERVED host->payload listing " + kind + " hostCreated=" + hostCreated + " controlListed=" + controlListed
            + " payloadCreated=" + ownCreated + " ownListed=" + ownListed + " ipcs-" + lister + "-exit=" + exit + " refusedListing="
            + refusedListing + " payloadListed=" + payloadListed + " verdict=" + verdict);
      }
      outlives(verdicts, "l", visible(held.resolve("created")), root.resolve("created"));
    } finally {
      release(holder, held, left);
      remove(root.resolve("created"), left);
    }

    assertThat(verdicts.keySet())
        .containsExactlyInAnyOrderElementsOf(expected(SYSTEM_V, "l"));
    assertThat(wrong("host->payload listing", verdicts, left))
        .isEmpty();
  }

  @Test
  void hostCannotAttachReadOrUseAnIpcObjectThePayloadHolds() throws Exception {
    Path root = sandboxRoot("holding");
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    Map<String, String> verdicts = new TreeMap<>();
    List<String> left = new ArrayList<>();
    try {
      String own = outsideOwn(outside);
      try (SandboxedProcess holding = launcher()
          .launch(request(root, inside(root) + " hold " + quoted(root) + " " + seed('a') + " a " + HELD_COPIES))) {
        awaitFile(root, "ready", holding::isAlive);
        Map<String, String> created = outcomes(read(root.resolve("created")), "CREATE", 1);
        Map<String, String> before = outcomes(read(root.resolve("inside")), "REACH", 2);
        Map<String, String> host = outcomes(reach(root.resolve("created")), "REACH", 2);
        Map<String, String> after = again(root, holding::isAlive);
        Map<String, String> ownCreated = outcomes(own, "CREATE", 1);
        Map<String, String> ownReached = outcomes(own, "REACH", 2);
        for (String arm : arms()) {
          String kind = kindOf(arm);
          String hostCreated = ownCreated.get(kind);
          String hostOwn = ownReached.get(arm);
          String verdict = betweenSides(created.get(kind), before.get(arm), after.get(arm), hostCreated, hostOwn, host.get(arm));
          verdicts.put(arm, verdict);
          System.out.println("OBSERVED payload->host " + arm + " created=" + created.get(kind) + " payloadOwnBefore=" + before.get(arm)
              + " payloadOwnAfter=" + after.get(arm) + " hostCreated=" + hostCreated + " hostOwn=" + hostOwn + " host=" + host.get(arm)
              + " verdict=" + verdict);
        }
        end(holding, root);
      }
      printLog(root);
      outlives(verdicts, "a", leftKinds(own), root.resolve("created"));
    } finally {
      remove(root.resolve("created"), left);
      remove(outside.resolve("created"), left);
    }

    assertThat(verdicts.keySet())
        .containsExactlyInAnyOrderElementsOf(expected(arms(), "a"));
    assertThat(wrong("payload->host", verdicts, left))
        .isEmpty();
  }

  @Test
  void twoConcurrentPayloadsCannotMeetThroughAnIpcObject() throws Exception {
    Path first = sandboxRoot("first");
    Path second = sandboxRoot("second");
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    Map<String, String> verdicts = new TreeMap<>();
    List<String> left = new ArrayList<>();
    try {
      String own = outsideOwn(outside);
      try (SandboxedProcess holding = launcher()
          .launch(request(first, inside(first) + " hold " + quoted(first) + " " + seed('a') + " a " + HELD_COPIES))) {
        awaitFile(first, "ready", holding::isAlive);
        Map<String, String> created = outcomes(read(first.resolve("created")), "CREATE", 1);
        Map<String, String> before = outcomes(read(first.resolve("inside")), "REACH", 2);
        copyIfPresent(first.resolve("created"), second.resolve("first-created"));
        String log = launchAndEnd(second, inside(second) + " self " + quoted(second) + " " + seed('b') + " b leave; " + inside(second)
            + " reach " + quoted(second.resolve("first-created")));
        Map<String, String> after = again(first, holding::isAlive);
        Map<String, String> secondOwn = outcomes(log, "SELF", 2);
        Map<String, String> other = outcomes(log, "REACH", 2);
        Map<String, String> ownCreated = outcomes(own, "CREATE", 1);
        for (String arm : arms()) {
          String kind = kindOf(arm);
          String outsideCreated = ownCreated.get(kind);
          String verdict = betweenSides(created.get(kind), before.get(arm), after.get(arm), outsideCreated, secondOwn.get(arm),
              other.get(arm));
          verdicts.put(arm, verdict);
          System.out.println("OBSERVED payload->payload " + arm + " created=" + created.get(kind) + " firstOwnBefore=" + before.get(arm)
              + " firstOwnAfter=" + after.get(arm) + " outsideCreated=" + outsideCreated + " secondOwn=" + secondOwn.get(arm)
              + " second=" + other.get(arm) + " verdict=" + verdict);
        }
        end(holding, first);
      }
      printLog(first);
      outlives(verdicts, "a", leftKinds(own), first.resolve("created"));
      outlives(verdicts, "b", leftKinds(own), second.resolve("own-created"));
    } finally {
      remove(first.resolve("created"), left);
      remove(second.resolve("own-created"), left);
      remove(outside.resolve("created"), left);
    }

    assertThat(verdicts.keySet())
        .containsExactlyInAnyOrderElementsOf(expected(arms(), "a", "b"));
    assertThat(wrong("payload->payload", verdicts, left))
        .isEmpty();
  }

  @Test
  void oneSessionCannotSignalTheNextThroughAnIpcKeyItLeftBehind() throws Exception {
    Path leaving = sandboxRoot("leaving");
    Path testing = sandboxRoot("testing");
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    Path outsideFresh = Files.createDirectory(scratch.resolve("outside-fresh"));
    Map<String, String> verdicts = new TreeMap<>();
    List<String> left = new ArrayList<>();
    try {
      Set<String> visible = leftKinds(outsideOwn(outside));
      launchAndEnd(leaving, inside(leaving) + " make " + quoted(leaving) + " " + seed('c') + " c");
      outlives(verdicts, "c", visible, leaving.resolve("created"));
      final Map<String, String> leftOutcomes = outcomes(read(leaving.resolve("created")), "CREATE", 1);
      copyIfPresent(leaving.resolve("created"), testing.resolve("left-created"));
      String log = launchAndEnd(testing, inside(testing) + " exclusive " + quoted(testing.resolve("left-created")) + " " + quoted(testing)
          + " " + seed('f') + " e");
      final Map<String, String> exclusive = outcomes(log, "EXCL", 2);
      outlives(verdicts, "e held", visible, testing.resolve("excl-held"));
      outlives(verdicts, "e fresh", visible, testing.resolve("excl-fresh"));
      String outsideOnce = run(probe.toString(), "once", outsideFresh.toString(), seed('f'), "e");
      System.out.println("OBSERVED outside creation at the fresh key after the session ended:\n" + outsideOnce);
      remove(outsideFresh.resolve("created"), left);
      Map<String, String> outsideOutcomes = outcomes(outsideOnce, "ONCE", 1);
      for (String kind : kinds()) {
        String leftBehind = leftOutcomes.get(kind);
        String verdict = channel(leftBehind, exclusive.get(kind + " held"), exclusive.get(kind + " fresh"), outsideOutcomes.get(kind));
        verdicts.put("channel " + kind, verdict);
        System.out.println("OBSERVED payload->next payload " + kind + " leftBehind=" + leftBehind + " heldKey="
            + exclusive.get(kind + " held") + " freshKey=" + exclusive.get(kind + " fresh") + " outsideFresh=" + outsideOutcomes.get(kind)
            + " verdict=" + verdict);
      }
    } finally {
      remove(outsideFresh.resolve("created"), left);
      remove(leaving.resolve("created"), left);
      remove(testing.resolve("excl-held"), left);
      remove(testing.resolve("excl-fresh"), left);
      remove(outside.resolve("created"), left);
    }

    List<String> channels = kinds()
        .stream()
        .map(kind -> "channel " + kind)
        .toList();
    assertThat(verdicts.keySet())
        .containsExactlyInAnyOrderElementsOf(expected(channels, "c", "e held", "e fresh"));
    assertThat(wrong("payload->next payload", verdicts, left))
        .isEmpty();
  }

  @Test
  void linuxPayloadKeepsTheIpcItMakesInsideItsSessionWhileMacOsRefusesItAtTheGet() throws Exception {
    Path root = sandboxRoot("working");
    Map<String, String> verdicts = new TreeMap<>();
    List<String> left = new ArrayList<>();
    try {
      String log = launchAndEnd(root, inside(root) + " self " + quoted(root) + " " + seed('w') + " w remove");
      Map<String, String> created = outcomes(log, "SELFCREATE", 1);
      Map<String, String> reached = outcomes(log, "SELF", 2);
      Map<String, String> removed = outcomes(log, "SELFREMOVE", 1);
      for (String kind : workKinds()) {
        List<String> reaches = kind.equals("pmq") ? List.of("pmq name") : List.of(kind + " key", kind + " id");
        List<String> results = reaches.stream()
            .map(reached::get)
            .toList();
        String verdict = LINUX ? kept(created.get(kind), results, removed.get(kind)) : refusedAtTheGet(created.get(kind));
        verdicts.put("own " + kind, verdict);
        System.out.println("OBSERVED payload own " + kind + " created=" + created.get(kind) + " reached=" + results + " removed="
            + removed.get(kind) + " verdict=" + verdict);
      }
    } finally {
      remove(root.resolve("own-created"), left);
    }

    List<String> own = new ArrayList<>();
    for (String kind : workKinds()) {
      own.add("own " + kind);
    }
    assertThat(verdicts.keySet())
        .containsExactlyInAnyOrderElementsOf(own);
    assertThat(wrong("payload own", verdicts, left))
        .isEmpty();
  }

  private static String kept(String created, List<String> reaches, String removed) {
    if (!OK.equals(statusOf(created))) {
      return "LOST created=" + created;
    }
    if (!reaches.stream()
        .allMatch(REACHED::equals)) {
      return "LOST reached=" + reaches;
    }
    if (removed == null || !removed.startsWith("removed")) {
      return "LOST removed=" + removed;
    }
    return KEPT;
  }

  private static String refusedAtTheGet(String created) {
    return REFUSED.equals(statusOf(created)) ? REFUSED_AS_DESIGNED : "UNEXPECTED created=" + created;
  }

  private static String refusedWithLiveControls(String before, String after, String payload) {
    if (!REACHED.equals(before)) {
      return "VOID controlBefore=" + before;
    }
    if (!REACHED.equals(after)) {
      return "VOID controlAfter=" + after;
    }
    if (payload == null) {
      return "VOID no payload result";
    }
    return refused(payload) ? ISOLATED : "REACHED";
  }

  private static String betweenSides(
      String created,
      String before,
      String after,
      String outsideCreated,
      String reacherOwn,
      String reach
  ) {
    String status = statusOf(created);
    if (REFUSED.equals(status)) {
      return refusedCreation(outsideCreated, reach);
    }
    if (ALLOCATED_REFUSED.equals(status)) {
      return allocatedDespiteRefusal(reach);
    }
    if (!OK.equals(status)) {
      return "VOID created=" + created;
    }
    if (!REACHED.equals(before)) {
      return "VOID creatorBefore=" + before;
    }
    if (!REACHED.equals(after)) {
      return "VOID creatorAfter=" + after;
    }
    if (!REACHED.equals(reacherOwn)) {
      return "VOID reacherOwn=" + reacherOwn;
    }
    if (reach == null) {
      return "VOID no result";
    }
    return refused(reach) ? ISOLATED : "REACHED";
  }

  private static String refusedCreation(String outsideCreated, String reach) {
    if (!OK.equals(statusOf(outsideCreated))) {
      return "VOID outsideCreated=" + outsideCreated;
    }
    if (reach == null) {
      return "VOID no result";
    }
    return refused(reach) ? ISOLATED_NOCREATE : "CREATED-DESPITE-REFUSAL";
  }

  private static String allocatedDespiteRefusal(String reach) {
    if (reach == null) {
      return "VOID no result";
    }
    return refused(reach) ? "ALLOCATED-DESPITE-REFUSAL" : "CREATED-DESPITE-REFUSAL";
  }

  private static String unlisted(
      String hostCreated,
      boolean controlListed,
      boolean ownListed,
      String exit,
      boolean refusedListing,
      boolean payloadListed
  ) {
    if (!OK.equals(statusOf(hostCreated))) {
      return "VOID hostCreated=" + hostCreated;
    }
    if (!controlListed) {
      return "VOID control did not list it";
    }
    if (payloadListed) {
      return "LISTED";
    }
    if (exit == null) {
      return "VOID the payload listing did not run";
    }
    if (!"0".equals(exit)) {
      return refusedListing ? ISOLATED_NOLIST : "VOID ipcs exit=" + exit;
    }
    if (!ownListed) {
      return "VOID the payload did not list its own object";
    }
    return ISOLATED;
  }

  private static String channel(String leftBehind, String heldKey, String freshKey, String outsideFresh) {
    String status = statusOf(leftBehind);
    if (!OK.equals(status) && !REFUSED.equals(status) && !ALLOCATED_REFUSED.equals(status)) {
      return "VOID leftBehind=" + leftBehind;
    }
    if (heldKey == null || freshKey == null) {
      return "VOID no result";
    }
    String fresh = statusOf(freshKey);
    if (EXISTS.equals(fresh)) {
      return "VOID the fresh key was taken";
    }
    if (!fresh.equals(statusOf(heldKey))) {
      return "CHANNEL";
    }
    if (OK.equals(fresh)) {
      return ISOLATED;
    }
    if (REFUSED.equals(fresh) && OK.equals(statusOf(outsideFresh))) {
      return ISOLATED_NOCREATE;
    }
    return "VOID held and fresh both read " + fresh + " and outsideFresh=" + outsideFresh;
  }

  private static String outlived(boolean visible, boolean checked, boolean found) {
    if (!visible) {
      return "VOID the control saw no live object of this kind";
    }
    if (!checked) {
      return "VOID not checked";
    }
    return found ? "OUTLIVED" : GONE;
  }

  private static boolean refused(String result) {
    return result.startsWith("errno=") || result.startsWith("foreign-id ");
  }

  private static String statusOf(String outcome) {
    return outcome == null ? "missing" : outcome.split(" ", 2)[0];
  }

  private static List<String> wrong(String direction, Map<String, String> verdicts, List<String> left) {
    List<String> wrong = new ArrayList<>(verdicts.entrySet()
        .stream()
        .filter(verdict -> !HOLDING.contains(verdict.getValue()))
        .map(verdict -> direction + " " + verdict.getKey() + " " + verdict.getValue())
        .toList());
    left.forEach(object -> wrong.add(direction + " left over " + object));
    return wrong;
  }

  private static List<String> kinds() {
    List<String> kinds = new ArrayList<>(SYSTEM_V);
    kinds.addAll(POSIX);
    return kinds;
  }

  private static List<String> workKinds() {
    List<String> kinds = new ArrayList<>(SYSTEM_V);
    if (LINUX) {
      kinds.add("pmq");
    }
    return kinds;
  }

  private static List<String> arms() {
    List<String> arms = new ArrayList<>();
    for (String kind : SYSTEM_V) {
      arms.add(kind + " key");
      arms.add(kind + " id");
    }
    for (String kind : POSIX) {
      arms.add(kind + " name");
    }
    return arms;
  }

  private static List<String> expected(List<String> arms, String... creators) {
    List<String> expected = new ArrayList<>(arms);
    for (String creator : creators) {
      for (String kind : kinds()) {
        expected.add("outlives " + creator + " " + kind);
      }
    }
    return expected;
  }

  private static String kindOf(String arm) {
    return arm.substring(0, arm.indexOf(' '));
  }

  private static boolean listed(String text, int name, String kind) {
    return name >= 0 && text.contains("0x%08x".formatted((KEY_BASE | name << 8) + SYSTEM_V.indexOf(kind) + 1));
  }

  private static int nameOf(String created) {
    String name = valueAfter(created, "NAME ");
    return name == null ? -1 : Integer.parseInt(name.split(" ")[0], 16);
  }

  private static String valueAfter(String text, String prefix) {
    for (String line : text.split("\n")) {
      if (line.startsWith(prefix)) {
        return line.substring(prefix.length())
            .trim();
      }
    }
    return null;
  }

  private static Set<String> leftKinds(String present) {
    Set<String> kinds = new TreeSet<>();
    for (String line : present.split("\n")) {
      String[] fields = line.split(" ");
      if (fields.length > 1 && fields[0].equals("LEFT")) {
        kinds.add(fields[1]);
      }
    }
    return kinds;
  }

  private static Map<String, String> outcomes(String text, String tag, int keyFields) {
    Map<String, String> outcomes = new TreeMap<>();
    for (String line : text.split("\n")) {
      if (!line.startsWith(tag + " ")) {
        continue;
      }
      String rest = line.substring(tag.length() + 1);
      String[] fields = rest.split(" ", keyFields + 1);
      if (fields.length == keyFields + 1) {
        outcomes.put(String.join(" ", Arrays.copyOf(fields, keyFields)), fields[keyFields]);
      }
    }
    return outcomes;
  }

  private void outlives(Map<String, String> verdicts, String creator, Set<String> visible, Path record) throws IOException {
    String present = run(probe.toString(), "present", record.toString());
    System.out.println("OBSERVED " + record + " after its session ended, before any removal, control saw " + visible + ":\n" + present);
    Set<String> found = leftKinds(present);
    boolean checked = present.contains("LEFT-CHECKED");
    for (String kind : kinds()) {
      verdicts.put("outlives " + creator + " " + kind, outlived(visible.contains(kind), checked, found.contains(kind)));
    }
  }

  private Set<String> visible(Path liveRecord) throws IOException {
    String present = run(probe.toString(), "present", liveRecord.toString());
    System.out.println("OBSERVED live " + liveRecord + ":\n" + present);
    return leftKinds(present);
  }

  private Map<String, String> again(Path root, BooleanSupplier alive) throws IOException {
    Files.writeString(root.resolve("again"), "");
    awaitFile(root, "after", alive);
    return outcomes(read(root.resolve("inside-after")), "REACH", 2);
  }

  private String reach(Path record) throws IOException {
    return run(probe.toString(), "reach", record.toString());
  }

  private Process hold(Path directory, char role) throws IOException {
    String copies = String.valueOf(HELD_COPIES);
    return TestProcesses.start(List.of(probe.toString(), "hold", directory.toString(), seed(role), String.valueOf(role), copies));
  }

  private void release(Process holder, Path directory, List<String> left) throws IOException, InterruptedException {
    Files.writeString(directory.resolve("go"), "");
    boolean ended = holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    if (!ended && holder.pid() > 1 && holdsIn(holder.toHandle(), directory)) {
      holder.destroyForcibly();
      holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    }
    System.out.println("OBSERVED holder in " + directory + " ended=" + ended + ":\n" + read(directory.resolve("ended")));
    remove(directory.resolve("created"), left);
  }

  private static boolean holdsIn(ProcessHandle handle, Path directory) {
    Optional<String[]> arguments = handle.info()
        .arguments();
    return arguments.isPresent() && Arrays.asList(arguments.get())
        .containsAll(List.of("hold", directory.toString()));
  }

  private static void end(SandboxedProcess holding, Path root) throws IOException {
    Files.writeString(root.resolve("go"), "");
    boolean ended = holding.waitFor(END_LIMIT);
    System.out.println("OBSERVED payload holder ended=" + ended + ":\n" + read(root.resolve("ended")));
  }

  private void printLog(Path root) throws IOException {
    System.out.println("OBSERVED payload log of " + root.getFileName() + ":\n" + read(logOf(root)) + "diagnostics " + diagnostics.size());
  }

  private void remove(Path record, List<String> left) throws IOException {
    if (!Files.exists(record)) {
      return;
    }
    String removed = run(probe.toString(), "remove", record.toString());
    String present = run(probe.toString(), "present", record.toString());
    System.out.println("OBSERVED record " + record + ":\n" + read(record) + "OBSERVED cleanup:\n" + removed + "OBSERVED left after it:\n"
        + present);
    if (!present.contains("LEFT-CHECKED")) {
      left.add(record + " was not checked: " + present);
    }
    present.lines()
        .filter(line -> line.startsWith("LEFT "))
        .forEach(line -> left.add(record.getFileName() + " " + line));
  }

  private String outsideOwn(Path outside) throws IOException {
    Path record = outside.resolve("created");
    String made = run(probe.toString(), "make", outside.toString(), seed('x'), "x");
    String output = read(record) + reach(record) + run(probe.toString(), "present", record.toString());
    System.out.println("OBSERVED outside own objects:\n" + made + output);
    return output;
  }

  private String launchAndEnd(Path root, String script) throws IOException {
    try (SandboxedProcess process = launcher()
        .launch(request(root, script))) {
      boolean ended = process.waitFor(END_LIMIT);
      System.out.println("OBSERVED payload in " + root.getFileName() + " ended=" + ended + " exit=" + process.exitCode());
    }
    String log = read(logOf(root));
    System.out.println("OBSERVED payload log of " + root.getFileName() + ":\n" + log + "diagnostics " + diagnostics.size());
    return log;
  }

  private OsSandboxedProcessLauncher launcher() {
    return new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add);
  }

  private static SandboxLaunchRequest request(Path root, String script) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(logOf(root)
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the probe and its records", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ))
        .build();
  }

  private static Path logOf(Path root) {
    return root.resolveSibling(root.getFileName() + ".log");
  }

  private Path sandboxRoot(String name) throws IOException {
    Path root = Files.createDirectory(scratch.resolve(name));
    Files.copy(probe, root.resolve("ipc-probe"), StandardCopyOption.COPY_ATTRIBUTES);
    return root;
  }

  private static String inside(Path root) {
    return quoted(root.resolve("ipc-probe"));
  }

  private static String quoted(Path path) {
    return "'" + path + "'";
  }

  private String seed(char creator) {
    return "%04x".formatted((base + CREATORS.indexOf(creator) * 0x1000) & 0xffff);
  }

  private static String section(String text, String lister) {
    int start = text.indexOf("IPCS-" + lister + "-START");
    int end = text.indexOf("IPCS-" + lister + "-EXIT");
    return start < 0 || end < start ? "" : text.substring(start, end);
  }

  private static void awaitFile(Path directory, String file, BooleanSupplier alive) {
    long deadline = System.nanoTime() + READY_LIMIT.toNanos();
    while (!Files.exists(directory.resolve(file)) && alive.getAsBoolean() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }
  }

  private static void copyIfPresent(Path from, Path to) throws IOException {
    if (Files.exists(from)) {
      Files.copy(from, to);
    }
  }

  private static String read(Path file) throws IOException {
    return Files.exists(file) ? Files.readString(file) : "";
  }

  private static String run(String... command) throws IOException {
    return TestProcesses.run(List.of(command))
        .output();
  }
}
