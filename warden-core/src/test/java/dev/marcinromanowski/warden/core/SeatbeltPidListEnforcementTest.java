package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ProcessInfoHost.AFTER;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.BEFORE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.INSIDE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.SIBLING;
import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltPidListEnforcementTest {

  private static final String LSOF = "/usr/sbin/lsof";
  private static final String PROBE =
      """
      #include <errno.h>
      #include <fcntl.h>
      #include <libproc.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/sysctl.h>
      #include <sys/wait.h>
      #include <unistd.h>

      enum { HIGHEST = 100000, ROOM = 8192, ROUNDS = 20 };

      static void say(const char *channel, const char *label, const char *verdict) {
        printf("%s|%s|%s\\n", channel, label, verdict);
        fflush(stdout);
      }

      static int kernel_table(unsigned char *seen) {
        int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
        size_t length = 0;
        memset(seen, 0, HIGHEST);
        if (sysctl(mib, 3, NULL, &length, NULL, 0) != 0) return -1;
        length += length / 2;
        struct kinfo_proc *table = malloc(length);
        if (sysctl(mib, 3, table, &length, NULL, 0) != 0) {
          free(table);
          return -1;
        }
        for (size_t i = 0; i < length / sizeof *table; i++) {
          pid_t pid = table[i].kp_proc.p_pid;
          if (pid > 0 && pid < HIGHEST) seen[pid] = 1;
        }
        free(table);
        return 0;
      }

      static void report(const char *channel, const char *label, int count, const pid_t *pids, pid_t wanted, int error) {
        if (count <= 0) {
          char verdict[32];
          snprintf(verdict, sizeof verdict, "errno=%d", error);
          say(channel, label, verdict);
          return;
        }
        int held = 0;
        for (int i = 0; i < count; i++) {
          held |= pids[i] == wanted;
        }
        say(channel, label, held ? "READ" : "absent");
      }

      int main(int argc, char **argv) {
        char label[16];
        int outside;
        if (argc < 3 || sscanf(argv[2], "%15[^:]:%d", label, &outside) != 2) return 64;
        char first;
        int file = open(argv[1], O_RDONLY);
        if (file >= 0 && read(file, &first, 1) == 1) {
          say("denied", "CTL", "READ");
        } else {
          char verdict[32];
          snprintf(verdict, sizeof verdict, "errno=%d", errno);
          say("denied", "CTL", verdict);
        }
        pid_t child = fork();
        if (child == 0) {
          execl("/bin/sleep", "sleep", "30", (char *)0);
          _exit(1);
        }
        static pid_t pids[ROOM];
        static unsigned char before[HIGHEST];
        static unsigned char after[HIGHEST];
        static unsigned char listed[HIGHEST];
        errno = 0;
        int count = proc_listchildpids(getpid(), pids, sizeof pids);
        report("children", "OWN", count, pids, child, errno);
        errno = 0;
        count = proc_listpids(PROC_UID_ONLY, getuid(), pids, sizeof pids);
        report("user", label, count <= 0 ? count : count / (int)sizeof pids[0], pids, outside, errno);
        int equal = 0;
        for (int round = 0; round < ROUNDS && !equal; round++) {
          if (kernel_table(before) != 0) {
            if (child > 0) kill(child, SIGKILL);
            return 65;
          }
          errno = 0;
          count = proc_listallpids(pids, sizeof pids);
          int error = errno;
          if (kernel_table(after) != 0) {
            if (child > 0) kill(child, SIGKILL);
            return 65;
          }
          if (count <= 0) {
            report("all", label, count, pids, outside, error);
            break;
          }
          memset(listed, 0, HIGHEST);
          equal = 1;
          for (int i = 0; i < count; i++) {
            if (pids[i] <= 0 || pids[i] >= HIGHEST) continue;
            listed[pids[i]] = 1;
            equal &= before[pids[i]] || after[pids[i]];
          }
          for (int pid = 1; pid < HIGHEST; pid++) {
            equal &= !(before[pid] && after[pid]) || listed[pid];
          }
        }
        if (count > 0) report("all", label, count, pids, outside, 0);
        say("table", label, before[outside] ? "READ" : "absent");
        say("sets", "ALL", equal ? "equal" : "different");
        errno = 0;
        say("alive", label, kill(outside, 0) == 0 || errno == EPERM ? "alive" : "gone");
        if (child > 0) {
          kill(child, SIGKILL);
          waitpid(child, NULL, 0);
        }
        say("END", "c", "done");
        return 0;
      }
      """;
  private static final String JAVA_PROBE =
      """
      import java.time.Duration;
      import java.util.concurrent.atomic.AtomicBoolean;
      import jdk.jfr.consumer.RecordingStream;
      public class SystemProcesses {
        public static void main(String[] arguments) throws Exception {
          String parent = Long.toString(ProcessHandle.current()
              .parent()
              .orElseThrow()
              .pid());
          AtomicBoolean any = new AtomicBoolean();
          AtomicBoolean ofTheParent = new AtomicBoolean();
          try (RecordingStream stream = new RecordingStream()) {
            stream.enable("jdk.SystemProcess")
                .withPeriod(Duration.ofSeconds(1));
            stream.onEvent("jdk.SystemProcess", event -> {
              any.set(true);
              if (parent.equals(event.getString("pid"))) {
                ofTheParent.set(true);
              }
            });
            stream.startAsync();
            Thread.sleep(5000);
            stream.stop();
          }
          System.out.println("events=" + any);
          System.out.println("parent=" + ofTheParent);
          System.out.println("done");
        }
      }
      """;

  @Test
  void payloadListsItsOwnChildAndExactlyThePidsTheProcessTableGivesItAnyway(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    Path denied = Files.writeString(outside.resolve("denied"), DECOY);
    ProcessInfoProbe holder = ProcessInfoProbe.compiledIn(workspace);
    Path probe = ServiceRoutes.compile(workspace, "pid-lists", PROBE);
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(denied));
    String output;
    Optional<Integer> exit;
    try (ProcessInfoTarget sibling = ProcessInfoTarget.started(outside, holder.holding(SIBLING, outside))) {
      List<String> question = List.of(probe.toString(), denied.toString(), sibling.token());
      String before = TestProcesses.run(question)
          .output();
      ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), question);
      String after = TestProcesses.run(question)
          .output();
      exit = inside.exitCode();
      output = ProcessInfoCells.marked(BEFORE, before) + ProcessInfoCells.marked(INSIDE, inside.output())
          + ProcessInfoCells.marked(AFTER, after);
    }
    System.out.println("[pid lists]\n" + output);

    List<String> phases = List.of(BEFORE, INSIDE, AFTER);
    Map<String, String> verdicts = ProcessInfoCells.parsed(output)
        .verdicts();
    assertThat(exit)
        .contains(0);
    assertThat(verdicts)
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("END"), List.of("c"), "done"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("alive"), List.of(SIBLING), "alive"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(BEFORE, AFTER), List.of("denied"), List.of("CTL"), "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("denied"), List.of("CTL"), "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("table"), List.of(SIBLING), "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("children"), List.of("OWN"), "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("all", "user"), List.of(SIBLING), "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("sets"), List.of("ALL"), "equal"));
  }

  @Test
  void payloadFindsItsOwnWorkingDirectoryThroughLsofAndNotItsLaunchers(@TempDir Path scratchParameter) throws IOException {
    Path workspace = scratchParameter.toRealPath();
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(FilesystemRule.allow(RulePath.glob("/**"), "pid list rows: every file", AccessKind.READ));
    rules.add(FilesystemRule.allow(RulePath.literal(LSOF), "pid list rows: lsof", AccessKind.READ, AccessKind.EXECUTE));
    List<String> question = List.of("/bin/sh", "-c", "cd '" + workspace + "' && "
        + "of() { found=$(" + LSOF + " -nP -a -p \"$2\" -d cwd -Fn 2>/dev/null); echo \"$1.exit=$?\"; "
        + "case \"$found\" in *\"n$PWD\"*) echo \"$1=mine\";; *n/*) echo \"$1=other\";; *) echo \"$1=none\";; esac; }; "
        + "of own $$; of launcher " + ProcessHandle.current()
            .pid() + "; echo done");

    SandboxExecResult outside = TestProcesses.run(question);
    ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), question);
    System.out.println("[lsof] outside=" + outside.output() + " inside=" + inside.output());

    assertThat(outside.output())
        .isEqualTo("own.exit=0\nown=mine\nlauncher.exit=0\nlauncher=other\ndone\n");
    assertThat(inside.output())
        .isEqualTo("own.exit=0\nown=mine\nlauncher.exit=1\nlauncher=none\ndone\n");
  }

  @Test
  void javaPayloadRecordsSystemProcessEventsAndNoneOfItsLauncher(@TempDir Path scratchParameter) throws IOException {
    Path workspace = scratchParameter.toRealPath();
    String javaHome = System.getProperty("java.home");
    Path source = Files.writeString(workspace.resolve("SystemProcesses.java"), JAVA_PROBE);
    List<String> command = List.of(javaHome + "/bin/java", "-XX:-UsePerfData", "-Djava.io.tmpdir=" + workspace,
        "-XX:FlightRecorderOptions=repository=" + workspace.resolve("repository"), source.toString());
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(javaHome));
    rules.addAll(ServiceRoutes.traversalOf(Path.of(javaHome), "pid list rows: the way to the runtime"));
    rules.addAll(ServiceRoutes.traversalOf(workspace, "pid list rows: the way to the workspace"));

    SandboxExecResult outside =
        TestProcesses.completed(TestProcesses.startWithoutTheWrapper(command), Duration.ofSeconds(30), command);
    ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), command);
    System.out.println("[system processes] outside=" + outside.output() + " inside=" + inside.output());

    assertThat(outside.output()
        .lines())
        .containsSequence("events=true", "parent=true", "done");
    assertThat(inside.output()
        .lines())
        .containsSequence("events=true", "parent=false", "done");
  }
}
