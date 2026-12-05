package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.tools.JavaCompiler;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GateVerdictTest {

  @TempDir
  Path tree;

  private static String inProject(String project, String path) {
    return project.isEmpty() ? path : project + "/" + path;
  }

  private void write(String path, String text) throws IOException {
    Path file = tree.resolve(path);
    Files.createDirectories(file.getParent());
    Files.writeString(file, text);
  }

  private void compile(String classesDirectory, String name, String declaration) throws IOException {
    Path source = tree.resolve("sources/" + name + ".java");
    write(
        "sources/" + name + ".java",
        "package a;\n\nimport dev.marcinromanowski.warden.kernelguard.KernelTest;\nimport org.junit.jupiter.api.*;\n"
            + "import org.junit.jupiter.api.condition.*;\n\n" + declaration + "\n"
    );
    Path classes = tree.resolve(classesDirectory);
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    StringWriter diagnostics = new StringWriter();
    try (StandardJavaFileManager files = javac.getStandardFileManager(null, null, StandardCharsets.UTF_8)) {
      boolean compiled = javac.getTask(
          diagnostics,
          files,
          null,
          List.of(
              "-d",
              classes.toString(),
              "-classpath",
              System.getProperty("java.class.path") + File.pathSeparator + classes,
              "-proc:none",
              "-nowarn"
          ),
          null,
          files.getJavaFileObjects(source)
      ).call();
      if (!compiled) {
        throw new IllegalStateException(diagnostics.toString());
      }
    }
    Files.delete(source);
  }

  private void kernelClass(String project, String sourceSet, String name, String annotations) throws IOException {
    compile(
        inProject(project, "build/classes/java/" + sourceSet),
        name,
        annotations + "@KernelTest\nclass " + name + " {\n}"
    );
  }

  private void result(String project, String gate, String suite, int tests, int skipped, String cases)
      throws IOException {
    write(
        inProject(project, "build/test-results/" + gate + "/TEST-" + suite + ".xml"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"" + suite + "\" tests=\"" + tests
            + "\" skipped=\"" + skipped + "\" failures=\"" + (cases.contains("<failure") ? 1 : 0)
            + "\" errors=\"" + (cases.contains("<error") ? 1 : 0) + "\" timestamp=\"x\">\n" + cases + "</testsuite>\n"
    );
  }

  private GateVerdict.Verdict verdict(int gradleExit) {
    return verdictOn("LINUX", gradleExit);
  }

  private GateVerdict.Verdict verdictOn(String platform, int gradleExit) {
    return GateVerdict.judge(tree, gradleExit, platform);
  }

  @Test
  void passesAProjectWhoseKernelClassesRanAndPassed() throws IOException {
    kernelClass("core", "test", "K", "");
    result("core", "kernelEnforcementGate", "a.K", 2, 0, "<testcase name=\"m\" classname=\"a.K\"/>\n");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isZero();
    assertThat(verdict.lines())
        .anySatisfy(line -> assertThat(line).matches("core +ran=2 skipped=0 failures=0"))
        .anySatisfy(line -> assertThat(line).matches("total +ran=2 skipped=0 failures=0"));
  }

  private static final String BARE_SKIP = "<testcase name=\"one\" classname=\"a.D\"><skipped/></testcase>\n";
  private static final String ASSUMPTION_SKIP = "<testcase name=\"one\" classname=\"a.A\"><skipped"
      + " message=\"org.opentest4j.TestAbortedException: Assumption failed\""
      + " type=\"org.opentest4j.TestAbortedException\">aborted</skipped></testcase>\n";

  private void ranElsewhere() throws IOException {
    kernelClass("core", "test", "K", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");
  }

  @Test
  void passesAKernelClassAnOsConditionKeepsOffThisPlatformThoughEveryTestSkipped() throws IOException {
    ranElsewhere();
    kernelClass("linuxonly", "test", "D", "@EnabledOnOs(OS.LINUX)\n");
    result("linuxonly", "kernelEnforcementGate", "a.D", 1, 1, BARE_SKIP);

    GateVerdict.Verdict verdict = verdictOn("MAC", 0);

    assertThat(verdict.code()).isZero();
    assertThat(verdict.lines())
        .anySatisfy(line -> assertThat(line).matches("linuxonly +ran=0 skipped=1 failures=0"))
        .anySatisfy(line -> assertThat(line).matches("total +ran=1 skipped=1 failures=0"));
  }

  @Test
  void refusesAKernelClassThatShouldRunOnThisPlatformWhoseEveryTestSkipped() throws IOException {
    ranElsewhere();
    kernelClass("linuxonly", "test", "D", "@EnabledOnOs(OS.LINUX)\n");
    result("linuxonly", "kernelEnforcementGate", "a.D", 1, 1, BARE_SKIP);

    GateVerdict.Verdict verdict = verdictOn("LINUX", 0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  NOTHING RAN of a.D, which should run on LINUX");
  }

  @Test
  void countsAKernelClassWithNoOsConditionAsOneThatRunsOnEveryPlatform() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "Off", "@Disabled\n");
    result("other", "kernelEnforcementGate", "a.Off", 1, 1, BARE_SKIP);

    assertThat(verdictOn("LINUX", 0).lines()).contains("  NOTHING RAN of a.Off, which should run on LINUX");
    assertThat(verdictOn("MAC", 0).code()).isEqualTo(3);
  }

  @Test
  void readsAnOsConditionThatDisablesAPlatformTheOtherWayRound() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "NotOnMac", "@DisabledOnOs(OS.MAC)\n");
    result("other", "kernelEnforcementGate", "a.NotOnMac", 1, 1, BARE_SKIP);

    assertThat(verdictOn("MAC", 0).code()).isZero();
    assertThat(verdictOn("LINUX", 0).code()).isEqualTo(3);
  }

  @Test
  void countsAnOsConditionThatAlsoNamesAnArchitectureAsNoExclusion() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "NotOnIntelMac", "@DisabledOnOs(value = OS.MAC, architectures = \"x86_64\")\n");
    result("other", "kernelEnforcementGate", "a.NotOnIntelMac", 1, 1, BARE_SKIP);

    assertThat(verdictOn("MAC", 0).code()).isEqualTo(3);
  }

  @Test
  void refusesAKernelClassThatShouldRunOnThisPlatformWhoseEveryTestAnAssumptionSkipped() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "A", "");
    result("other", "kernelEnforcementGate", "a.A", 1, 1, ASSUMPTION_SKIP);

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  NOTHING RAN of a.A, which should run on LINUX");
  }

  @Test
  void refusesAKernelClassThatShouldRunOnThisPlatformReportedWithNoTest() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "E", "");
    result("other", "kernelEnforcementGate", "a.E", 0, 0, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  NOTHING RAN of a.E, which should run on LINUX");
  }

  @Test
  void refusesAKernelClassThatNoGuestPlatformAdmits() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "OnlyBsd", "@EnabledOnOs(OS.FREEBSD)\n");
    result("other", "kernelEnforcementGate", "a.OnlyBsd", 1, 1, BARE_SKIP);
    kernelClass("other", "test", "NeitherGuest", "@DisabledOnOs({OS.LINUX, OS.MAC})\n");
    result("other", "kernelEnforcementGate", "a.NeitherGuest", 1, 1, BARE_SKIP);

    GateVerdict.Verdict verdict = verdictOn("MAC", 0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains(
        "  NO GUEST RUNS a.OnlyBsd, whose OS condition admits neither LINUX nor MAC",
        "  NO GUEST RUNS a.NeitherGuest, whose OS condition admits neither LINUX nor MAC"
    );
  }

  @Test
  void readsAnEnabledOnOsThatNamesNoPlatformAsEveryPlatform() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "ArmOnly", "@EnabledOnOs(architectures = \"aarch64\")\n");
    result("other", "kernelEnforcementGate", "a.ArmOnly", 1, 1, BARE_SKIP);

    assertThat(verdictOn("LINUX", 0).lines()).contains("  NOTHING RAN of a.ArmOnly, which should run on LINUX");
  }

  @Test
  void readsTheTreeThePlatformAndGradlesExitFromItsArguments() throws IOException {
    ranElsewhere();

    assertThat(GateVerdict.fromArguments(new String[] {tree.toString(), "MAC"}).code()).isZero();
    assertThat(GateVerdict.fromArguments(new String[] {tree.toString(), "LINUX", "1"}).code()).isEqualTo(1);
  }

  @Test
  void judgesALinuxOnlyKernelClassOnThePlatformItsArgumentNames() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "LinuxOnly", "@EnabledOnOs(OS.LINUX)\n");
    result("other", "kernelEnforcementGate", "a.LinuxOnly", 1, 1, BARE_SKIP);

    GateVerdict.Verdict onMac = GateVerdict.fromArguments(new String[] {tree.toString(), "MAC"});
    GateVerdict.Verdict onLinux = GateVerdict.fromArguments(new String[] {tree.toString(), "LINUX"});

    assertThat(onMac.code()).isZero();
    assertThat(onLinux.code()).isEqualTo(3);
    assertThat(onLinux.lines()).contains("  NOTHING RAN of a.LinuxOnly, which should run on LINUX");
  }

  @Test
  void judgesAMacOnlyKernelClassOnThePlatformItsArgumentNames() throws IOException {
    ranElsewhere();
    kernelClass("other", "test", "MacOnly", "@EnabledOnOs(OS.MAC)\n");
    result("other", "kernelEnforcementGate", "a.MacOnly", 1, 1, BARE_SKIP);

    GateVerdict.Verdict onLinux = GateVerdict.fromArguments(new String[] {tree.toString(), "LINUX"});
    GateVerdict.Verdict onMac = GateVerdict.fromArguments(new String[] {tree.toString(), "MAC"});

    assertThat(onLinux.code()).isZero();
    assertThat(onMac.code()).isEqualTo(3);
    assertThat(onMac.lines()).contains("  NOTHING RAN of a.MacOnly, which should run on MAC");
  }

  @Test
  void refusesToJudgeWithoutAGuestPlatform() throws IOException {
    ranElsewhere();

    for (String[] arguments : new String[][] {{tree.toString()}, {tree.toString(), "darwin"}, {tree.toString(), "0"},
        {tree.toString(), "LINUX", "one"}, {tree.toString(), "LINUX", "1", "extra"}}) {
      GateVerdict.Verdict verdict = GateVerdict.fromArguments(arguments);
      assertThat(verdict.code()).isEqualTo(2);
      assertThat(verdict.lines()).containsExactly("usage: GateVerdict <tree> LINUX|MAC [gradle-exit]");
    }
  }

  @Test
  void refusesAMachineOnWhichNoTestExecutedThoughNoKernelClassShouldRunThere() throws IOException {
    kernelClass("linuxonly", "test", "D", "@EnabledOnOs(OS.LINUX)\n");
    result("linuxonly", "kernelEnforcementGate", "a.D", 1, 1, BARE_SKIP);

    GateVerdict.Verdict verdict = verdictOn("MAC", 0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("NOTHING RAN on this machine, so no gate here proved anything");
  }

  @Test
  void refusesAProjectWhoseKernelClassNoGateReported() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "L", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  ABSENT a.L, which no gate reported on this machine");
  }

  @Test
  void refusesGateReportsWithNoKernelClassBesideThem() throws IOException {
    result("core", "kernelEnforcementGate", "a.K", 3, 0, "<testcase name=\"m\" classname=\"a.K\"/>\n");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).anySatisfy(line -> assertThat(line).startsWith("NO KERNEL CLASS FOUND under "));
  }

  @Test
  void refusesATreeThatHoldsNoKernelClass() {
    assertThat(verdict(0).code()).isEqualTo(3);
  }

  @Test
  void failsOnAFailedCaseAndNamesIt() throws IOException {
    kernelClass("core", "test", "K", "");
    result(
        "core",
        "kernelEnforcementGate",
        "a.K",
        2,
        0,
        "<testcase name=\"good\" classname=\"a.K\"/>\n"
            + "<testcase name=\"bad\" classname=\"a.K\"><failure message=\"no\"/></testcase>\n"
    );

    GateVerdict.Verdict verdict = verdict(1);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines()).contains("  FAILED K#bad");
  }

  @Test
  void failsOnAFailedCaseEvenWhereGradleReportedSuccess() throws IOException {
    kernelClass("core", "test", "K", "");
    result(
        "core",
        "kernelEnforcementGate",
        "a.K",
        1,
        0,
        "<testcase name=\"bad\" classname=\"a.K\"><failure message=\"no\"/></testcase>\n"
    );

    assertThat(verdict(0).code()).isEqualTo(1);
  }

  @Test
  void failsWhereGradleFailedWithNoFailedCase() throws IOException {
    kernelClass("core", "test", "K", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");

    GateVerdict.Verdict verdict = verdict(1);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines()).contains("gradle exited 1 with no failed case recorded");
  }

  @Test
  void countsANestedClassTowardsItsOuterClass() throws IOException {
    compile("core/build/classes/java/test", "K", "@KernelTest\nclass K {\n  @Nested\n  class Inner {\n  }\n}");
    result("core", "kernelEnforcementGate", "a.K$Inner", 1, 0, "");

    assertThat(verdict(0).code()).isZero();
  }

  @Test
  void countsAReportedClassOnlyTowardsTheKernelClassItBelongsTo() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "KTwo", "");
    compile("core/build/classes/java/test", "Plain", "class Plain {\n  class Inner {\n  }\n}");
    result("core", "kernelEnforcementGate", "a.KTwo", 1, 0, "");
    result("core", "kernelEnforcementGate", "a.K$Weird", 1, 0, "");
    result("core", "kernelEnforcementGate", "a.Plain$Inner", 1, 0, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  ABSENT a.K, which no gate reported on this machine");
  }

  @Test
  void failsOnAnErrorAndNamesIt() throws IOException {
    kernelClass("core", "test", "K", "");
    result(
        "core",
        "kernelEnforcementGate",
        "a.K",
        2,
        0,
        "<testcase name=\"good\" classname=\"a.K\"/>\n"
            + "<testcase name=\"boom\" classname=\"a.K\"><error message=\"no\"/></testcase>\n"
    );

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines())
        .contains("  FAILED K#boom")
        .anySatisfy(line -> assertThat(line).matches("core +ran=2 skipped=0 failures=1"));
  }

  @Test
  void failsOnAReportItCannotReadAndNamesIt() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "L", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");
    write("core/build/test-results/kernelEnforcementGate/TEST-a.L.xml", "<testsuite name=\"a.L\" tests=");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines()).anySatisfy(line -> assertThat(line).startsWith("  FAILED L#unreadable report"));
  }

  @Test
  void reportsAnAbsentClassBeforeAFailedCase() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "L", "");
    result(
        "core",
        "kernelEnforcementGate",
        "a.K",
        1,
        0,
        "<testcase name=\"bad\" classname=\"a.K\"><failure message=\"no\"/></testcase>\n"
    );

    GateVerdict.Verdict verdict = verdict(1);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  FAILED K#bad", "  ABSENT a.L, which no gate reported on this machine");
  }

  @Test
  void readsaClassOnlyTheOwnAddressGateRunsAsSetupGatedOnMacOsWhenNoGateReportedIt() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "O", "@Tag(\"own-address-setup\")\n");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");

    GateVerdict.Verdict verdict = verdictOn("MAC", 0);

    assertThat(verdict.code()).isZero();
    assertThat(verdict.lines())
        .contains("  SETUP GATED a.O, which only ownAddressEnforcementGate runs, with its setup")
        .noneMatch(line -> line.startsWith("  ABSENT"));
  }

  @Test
  void readsaClassOnlyTheOwnAddressGateRunsAsAbsentOnLinuxWhenNoGateReportedIt() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "O", "@Tag(\"own-address-setup\")\n@EnabledOnOs(OS.LINUX)\n");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines())
        .contains("  ABSENT a.O, which ownAddressEnforcementGate runs on LINUX with its setup, and no run of it reported it")
        .noneMatch(line -> line.startsWith("  SETUP GATED"));
  }

  @Test
  void judgesaClassOnlyTheOwnAddressGateRunsLikeAnyOtherOnceThatGateReportedIt() throws IOException {
    kernelClass("core", "test", "K", "");
    kernelClass("core", "test", "O", "@Tag(\"own-address-setup\")\n");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");
    result("core", "ownAddressEnforcementGate", "a.O", 2, 2, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  NOTHING RAN of a.O, which should run on LINUX");
  }

  @Test
  void readsTheGatesOfEverySuiteAndNoOtherTask() throws IOException {
    kernelClass("core", "integrationTest", "K", "");
    kernelClass("core", "test", "S", "@Tag(\"session-sweep\")\n");
    result("core", "integrationTestKernelEnforcementGate", "a.K", 1, 0, "");
    result("core", "test", "a.S", 1, 0, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines())
        .contains("  ABSENT a.S, which no gate reported on this machine")
        .doesNotContain("  ABSENT a.K, which no gate reported on this machine");
  }

  @Test
  void expectsAResultOnlyFromAConcreteTopLevelClassThatDeclaresKernelTestItself() throws IOException {
    kernelClass("core", "test", "K", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");
    compile("core/build/classes/java/test", "Base", "@KernelTest\nabstract class Base {\n}");
    compile("core/build/classes/java/test", "Sub", "class Sub extends Base {\n}");
    compile("core/build/classes/java/test", "Contract", "@KernelTest\ninterface Contract {\n}");
    compile("core/build/classes/java/test", "Implements", "class Implements implements Contract {\n}");
    compile("core/build/classes/java/test", "Bare", "@Tag(\"kernel\")\nclass Bare {\n}");
    compile("core/build/classes/java/test", "Holder", "class Holder {\n  @KernelTest\n  static class Inner {\n  }\n}");

    assertThat(verdict(0).code()).isZero();
  }

  @Test
  void expectsAResultFromAKernelClassHoweverItsSourceSpellsTheAnnotation() throws IOException {
    compile("core/build/classes/java/test", "Qualified", "@dev.marcinromanowski.warden.kernelguard.KernelTest\nclass Qualified {\n}");
    compile("core/build/classes/java/test", "Spaced", "@ KernelTest ( )\nclass Spaced {\n}");
    compile("core/build/classes/java/test", "Interleaved", "@/* the guard's */KernelTest\nclass Interleaved {\n}");
    compile("core/build/classes/java/test", "Escaped", "\\u0040KernelTest\nclass Escaped {\n}");
    compile("core/build/classes/java/test", "Inline", "@KernelTest final class Inline {\n}");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains(
        "  ABSENT a.Qualified, which no gate reported on this machine",
        "  ABSENT a.Spaced, which no gate reported on this machine",
        "  ABSENT a.Interleaved, which no gate reported on this machine",
        "  ABSENT a.Escaped, which no gate reported on this machine",
        "  ABSENT a.Inline, which no gate reported on this machine"
    );
  }

  @Test
  void namesTheRootProjectWithADot() throws IOException {
    kernelClass("", "test", "K", "");
    result("", "kernelEnforcementGate", "a.K", 1, 0, "");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isZero();
    assertThat(verdict.lines()).anySatisfy(line -> assertThat(line).matches("\\. +ran=1 skipped=0 failures=0"));
  }

  @Test
  void readsNothingUnderAGradleDirectory() throws IOException {
    kernelClass("core", "test", "K", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");
    kernelClass("core/.gradle/cache", "test", "Cached", "");
    result(
        "core/.gradle/cache",
        "kernelEnforcementGate",
        "a.Stale",
        1,
        0,
        "<testcase name=\"bad\" classname=\"a.Stale\"><failure message=\"no\"/></testcase>\n"
    );

    assertThat(verdict(0).code()).isZero();
  }

  @Test
  void failsOnAClassFileItCannotRead() throws IOException {
    kernelClass("core", "test", "K", "");
    result("core", "kernelEnforcementGate", "a.K", 1, 0, "");
    write("core/build/classes/java/test/a/Broken.class", "not a class file");

    GateVerdict.Verdict verdict = verdict(0);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines()).anySatisfy(line -> assertThat(line)
        .startsWith("  UNREADABLE core/build/classes/java/test/a/Broken.class"));
  }
}
