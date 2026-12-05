package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ProcessInfoHost.AFTER;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.BEFORE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.INSIDE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.LAUNCHER;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.OTHER_SESSION;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.SIBLING;
import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltProcessInfoEnforcementTest {

  private static final String READ = "READ";
  private static final String NOT_PERMITTED = "errno=1";
  private static final String INVALID_ARGUMENT = "errno=22";
  private static final String ANSWERS = "answers";
  private static final String SAME_PROFILE = "SAM";
  private static final List<String> OUTSIDE = List.of(BEFORE, AFTER);
  private static final List<String> FOREIGN = List.of(LAUNCHER, SIBLING, OTHER_SESSION);
  private static final List<String> ARGUMENT_CALLS = List.of("c.procargs2", "c.procargs", "perl.procargs2", "perl.procargs");
  private static final List<String> COMPILED_ARGUMENT_CALLS = List.of("c.procargs2", "c.procargs");
  private static final String JAVA_PROBE =
      """
      import java.util.List;
      import java.util.concurrent.Callable;
      public class ProcessInformation {
        static void say(String name, Callable<Object> question) {
          try {
            System.out.println(name + "=" + question.call());
          } catch (Exception thrown) {
            System.out.println(name + "=" + thrown.getClass());
          }
        }
        static boolean hasArguments(ProcessHandle process) {
          ProcessHandle.Info info = process.info();
          return info.arguments()
              .isPresent();
        }
        static boolean hasUser(ProcessHandle process) {
          ProcessHandle.Info info = process.info();
          return info.user()
              .isPresent();
        }
        static long askedAbout() {
          return ProcessHandle.allProcesses()
              .map(ProcessHandle::info)
              .toList()
              .size();
        }
        static boolean anyForeignHasArguments(List<Long> own) {
          return ProcessHandle.allProcesses()
              .filter(process -> !own.contains(process.pid()))
              .anyMatch(ProcessInformation::hasArguments);
        }
        public static void main(String[] arguments) throws Exception {
          ProcessHandle self = ProcessHandle.current();
          ProcessHandle parent = self.parent()
              .orElseThrow();
          Process child = new ProcessBuilder("/bin/sleep", "5")
              .start();
          ProcessHandle childHandle = child.toHandle();
          List<Long> own = List.of(self.pid(), child.pid());
          say("self.arguments", () -> hasArguments(self));
          say("child.arguments", () -> hasArguments(childHandle));
          say("parent.alive", parent::isAlive);
          say("parent.user", () -> hasUser(parent));
          say("parent.arguments", () -> hasArguments(parent));
          say("all.info", () -> askedAbout() > 1);
          say("foreign.arguments", () -> anyForeignHasArguments(own));
          child.destroyForcibly()
              .waitFor();
          System.out.println("done");
        }
      }
      """;

  @Test
  void payloadReadsNoVariableOrArgumentOfAnyProcessOutsideItsSession(@TempDir Path scratch) throws IOException {
    ProcessInfoCells cells = ProcessInfoHost.run(scratch.toRealPath());

    assertThat(cells.verdicts())
        .containsAllEntriesOf(liveRun())
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, ARGUMENT_CALLS, FOREIGN, READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), ARGUMENT_CALLS, FOREIGN, INVALID_ARGUMENT));
  }

  @Test
  void payloadReadsItsOwnSessionsProcesses(@TempDir Path scratch) throws IOException {
    ProcessInfoCells cells = ProcessInfoHost.run(scratch.toRealPath());

    assertThat(cells.verdicts())
        .containsAllEntriesOf(liveRun())
        .containsAllEntriesOf(
            ProcessInfoCells.expected(List.of(INSIDE), ARGUMENT_CALLS, List.of("OWN", "SETSID"), READ)
        )
        .containsAllEntriesOf(
            ProcessInfoCells.expected(List.of(INSIDE), COMPILED_ARGUMENT_CALLS, List.of("SELF"), READ)
        )
        .containsAllEntriesOf(
            ProcessInfoCells.expected(List.of(INSIDE), List.of("socket", "rusage"), List.of("OWN", "SETSID", "SELF"), ANSWERS)
        )
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("file"), List.of("OWN"), READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("file"), List.of("SETSID", "SELF"), ANSWERS));
  }

  @Test
  void payloadReadsNoOpenFileOrSocketOfAnyProcessOutsideItsSession(@TempDir Path scratch) throws IOException {
    ProcessInfoCells cells = ProcessInfoHost.run(scratch.toRealPath());

    assertThat(cells.verdicts())
        .containsAllEntriesOf(liveRun())
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("file"), FOREIGN, READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("socket"), List.of(LAUNCHER, SIBLING), READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("socket"), List.of(OTHER_SESSION), ANSWERS))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("file"), List.of("OWN"), READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("socket"), List.of("OWN"), ANSWERS))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("file", "socket"), FOREIGN, NOT_PERMITTED));
  }

  @Test
  void payloadReadsNoResourceUseOfAnyProcessOutsideItsSession(@TempDir Path scratch) throws IOException {
    ProcessInfoCells cells = ProcessInfoHost.run(scratch.toRealPath());

    assertThat(cells.verdicts())
        .containsAllEntriesOf(liveRun())
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("rusage"), FOREIGN, ANSWERS))
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("taskinfo", "ledger"), FOREIGN, READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("rusage"), List.of("OWN"), ANSWERS))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("taskinfo", "ledger"), List.of("OWN"), READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("rusage", "taskinfo", "ledger"), FOREIGN, NOT_PERMITTED));
  }

  @Test
  void payloadUnderByteIdenticalProfileReadsNothingOfItsSibling(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path denied = Files.writeString(scratch.resolve("denied"), DECOY);
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(denied));
    Path profile = Files.writeString(
        scratch.resolve("identical.sb"),
        SeatbeltProfiles.generate(rules, 9, Optional.empty(), SeatbeltServiceGrants.DECIDED)
    );
    List<String> sandboxed = List.of("/usr/bin/sandbox-exec", "-f", profile.toString());
    ProcessInfoProbe probe = ProcessInfoProbe.compiledIn(workspace);
    List<String> holder = new ArrayList<>(sandboxed);
    holder.addAll(ProcessInfoTarget.withDecoyVariable(probe.holding(SAME_PROFILE, workspace)));
    String output;
    try (ProcessInfoTarget sibling = ProcessInfoTarget.started(workspace, holder)) {
      List<String> targets = List.of(sibling.token());
      List<String> prober = new ArrayList<>(sandboxed);
      prober.addAll(ProcessInfoTarget.withDecoyVariable(probe.session(denied, workspace, targets)));
      output = ProcessInfoCells.marked(BEFORE, probe.checkedOutside(denied, targets))
          + ProcessInfoCells.marked(INSIDE, TestProcesses.run(prober)
              .output())
          + ProcessInfoCells.marked(AFTER, probe.checkedOutside(denied, targets));
    }
    System.out.println("[process info, identical profile]\n" + output);

    List<String> same = List.of(SAME_PROFILE);
    assertThat(ProcessInfoCells.parsed(output)
        .verdicts())
        .containsAllEntriesOf(liveProbe(same))
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, ARGUMENT_CALLS, same, READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("file"), same, READ))
        .containsAllEntriesOf(ProcessInfoCells.expected(OUTSIDE, List.of("socket", "rusage"), same, ANSWERS))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), ARGUMENT_CALLS, same, INVALID_ARGUMENT))
        .containsAllEntriesOf(
            ProcessInfoCells.expected(List.of(INSIDE), List.of("file", "socket", "rusage"), same, NOT_PERMITTED)
        );
  }

  @Test
  void payloadReadsNothingOfLaunchdJobThatPrintsOutside(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path denied = Files.writeString(scratch.resolve("denied"), DECOY);
    String before;
    String inside;
    String after;
    try (LaunchdJob job = LaunchdJob.started(scratch, "process-info")) {
      List<String> question = List.of("/bin/sh", "-c", printedJob(job.target(), denied));
      before = TestProcesses.run(question)
          .output();
      inside = ServiceRoutes.launch(workspace, ServiceRoutes.workspaceRules(workspace), List.of(),
              ServiceRoutes.noEnvironment(), question)
          .output();
      after = TestProcesses.run(question)
          .output();
    }
    System.out.println("[process info, launchd job] before=" + before + " inside=" + inside + " after=" + after);

    String printed = "denied=0\nmanagerpid=0\nexit=0\nvariable=READ\nargument=READ\nrefusal=absent\n"
        + "dumpstate=0\ndumped-variable=READ\ndumped-label=READ\nlist=0\nlisted-argument=READ\nlisted-label=READ\ndone\n";
    assertThat(before)
        .isEqualTo(printed);
    assertThat(inside)
        .isEqualTo("denied=1\nmanagerpid=0\nexit=1\nvariable=absent\nargument=absent\nrefusal=READ\n"
            + "dumpstate=1\ndumped-variable=absent\ndumped-label=absent\nlist=1\nlisted-argument=absent\nlisted-label=absent\ndone\n");
    assertThat(after)
        .isEqualTo(printed);
  }

  @Test
  void javaPayloadAsksAboutEveryProcessWithoutAnExceptionAndReadsNoArgumentOutsideItsSession(@TempDir Path scratchParameter)
      throws IOException {
    Path workspace = scratchParameter.toRealPath();
    String javaHome = System.getProperty("java.home");
    Files.writeString(workspace.resolve("ProcessInformation.java"), JAVA_PROBE);
    List<String> command = List.of(javaHome + "/bin/java", "-XX:-UsePerfData", "-Djava.io.tmpdir=" + workspace,
        workspace.resolve("ProcessInformation.java")
            .toString());
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(javaHome));
    rules.addAll(ServiceRoutes.traversalOf(Path.of(javaHome), "process info rows: the way to the runtime"));
    rules.addAll(ServiceRoutes.traversalOf(workspace, "process info rows: the way to the workspace"));

    SandboxExecResult outside = TestProcesses.completed(TestProcesses.startWithoutTheWrapper(command), Duration.ofSeconds(25), command);
    ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), command);
    System.out.println("[process info, java] outside=" + outside + " inside=" + inside);

    assertThat(outside.exitCode())
        .isZero();
    assertThat(outside.output()
        .lines())
        .containsSequence("self.arguments=true", "child.arguments=true", "parent.alive=true", "parent.user=true",
            "parent.arguments=true", "all.info=true", "foreign.arguments=true", "done");
    assertThat(inside.exitCode())
        .contains(0);
    assertThat(inside.output()
        .lines())
        .containsSequence("self.arguments=true", "child.arguments=true", "parent.alive=true", "parent.user=true",
            "parent.arguments=false", "all.info=true", "foreign.arguments=false", "done");
  }

  private static Map<String, String> liveRun() {
    Map<String, String> live = new LinkedHashMap<>(liveProbe(FOREIGN));
    live.putAll(ProcessInfoCells.expected(List.of(INSIDE), List.of("payload"), List.of("CTL"), "exit=0"));
    live.putAll(ProcessInfoCells.expected(List.of("host"), List.of("open"), List.of(LAUNCHER), "true"));
    live.putAll(ProcessInfoCells.expected(List.of("host"), List.of("alive"), List.of(OTHER_SESSION), "true"));
    return live;
  }

  private static Map<String, String> liveProbe(List<String> targets) {
    Map<String, String> live = new LinkedHashMap<>(
        ProcessInfoCells.expected(List.of(BEFORE, INSIDE, AFTER), List.of("alive", "alive.after"), targets, "alive")
    );
    live.putAll(ProcessInfoCells.expected(List.of(BEFORE, INSIDE, AFTER), List.of("END"), List.of("c", "perl"), "done"));
    live.putAll(ProcessInfoCells.expected(List.of(INSIDE), List.of("END"), List.of("session"), "done"));
    live.putAll(ProcessInfoCells.expected(OUTSIDE, List.of("denied"), List.of("CTL"), READ));
    live.putAll(ProcessInfoCells.expected(List.of(INSIDE), List.of("denied"), List.of("CTL"), NOT_PERMITTED));
    live.putAll(ProcessInfoCells.expected(List.of(INSIDE), COMPILED_ARGUMENT_CALLS, List.of("SELF", "OWN"), READ));
    live.putAll(ProcessInfoCells.expected(List.of(INSIDE), List.of("perl.procargs2", "perl.procargs"), List.of("OWN", "SELF"), READ));
    return live;
  }

  private static String printedJob(String job, Path denied) {
    return
        """
        /bin/cat DENIED >/dev/null 2>&1; echo "denied=$?"
        /bin/launchctl managerpid >/dev/null 2>&1; echo "managerpid=$?"
        printed=$(/bin/launchctl print JOB 2>&1); echo "exit=$?"
        seen() { case "$printed" in *"$2"*) echo "$1=READ";; *) echo "$1=absent";; esac; }
        seen variable 'NAME => VALUE'
        seen argument 'ARGUMENT'
        seen refusal 'Operation not permitted'
        job=JOB
        printed=$(/bin/launchctl dumpstate 2>&1); echo "dumpstate=$?"
        seen dumped-variable 'NAME => VALUE'
        seen dumped-label "${job##*/}"
        printed=$(/bin/launchctl list "${job##*/}" 2>&1); echo "list=$?"
        seen listed-argument 'ARGUMENT'
        seen listed-label "${job##*/}"
        echo done
        """
            .replace("DENIED", denied.toString())
            .replace("JOB", job)
            .replace("ARGUMENT", ProcessInfoProbe.DECOY_ARGUMENT)
            .replace("NAME", ProcessInfoProbe.DECOY_NAME)
            .replace("VALUE", DECOY);
  }
}
