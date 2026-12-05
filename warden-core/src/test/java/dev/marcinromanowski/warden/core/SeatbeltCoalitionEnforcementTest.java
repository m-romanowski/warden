package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ProcessInfoHost.AFTER;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.BEFORE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.INSIDE;
import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltCoalitionEnforcementTest {

  private static final String LAUNCHER = "JVM";
  private static final String JOB = "JOB";
  private static final String OWN = "OWN";
  private static final String PROBE =
      """
      #include <errno.h>
      #include <fcntl.h>
      #include <libproc.h>
      #include <signal.h>
      #include <stdint.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <unistd.h>

      extern int coalition_info_resource_usage(uint64_t coalition, void *usage, size_t size);
      extern int coalition_info_pid_list(uint64_t coalition, void *pids, size_t *size);

      enum { COALITION_IDS = 20, PIDS = 4096 };

      static void say(const char *channel, const char *label, const char *verdict) {
        printf("%s|%s|%s\\n", channel, label, verdict);
        fflush(stdout);
      }

      static void say_errno(const char *channel, const char *label, int error) {
        char verdict[32];
        snprintf(verdict, sizeof verdict, "errno=%d", error);
        say(channel, label, verdict);
      }

      static uint64_t resource_coalition(pid_t pid) {
        uint64_t ids[5] = {0};
        return proc_pidinfo(pid, COALITION_IDS, 0, ids, sizeof ids) > 0 ? ids[0] : 0;
      }

      static void check(const char *label, pid_t pid, uint64_t coalition) {
        errno = 0;
        say("alive", label, kill(pid, 0) == 0 || errno == EPERM ? "alive" : "gone");
        uint64_t usage[128] = {0};
        errno = 0;
        if (coalition_info_resource_usage(coalition, usage, sizeof usage) != 0) {
          say_errno("usage", label, errno);
        } else {
          int counted = 0;
          for (int i = 0; i < 128; i++) {
            counted |= usage[i] != 0;
          }
          say("usage", label, counted ? "READ" : "zero");
        }
        static int pids[PIDS];
        size_t size = sizeof pids;
        memset(pids, 0, size);
        errno = 0;
        if (coalition_info_pid_list(coalition, pids, &size) != 0) {
          say_errno("pids", label, errno);
        } else {
          int held = 0;
          for (size_t i = 0; i < size / sizeof pids[0] && i < PIDS; i++) {
            held |= pids[i] == pid;
          }
          say("pids", label, held ? "READ" : "absent");
        }
        errno = 0;
        say("alive.after", label, kill(pid, 0) == 0 || errno == EPERM ? "alive" : "gone");
      }

      int main(int argc, char **argv) {
        if (argc == 3 && strcmp(argv[1], "id") == 0) {
          printf("%llu", resource_coalition(atoi(argv[2])));
          return 0;
        }
        if (argc < 3 || strcmp(argv[1], "check") != 0) return 64;
        char first;
        int file = open(argv[2], O_RDONLY);
        if (file >= 0 && read(file, &first, 1) == 1) {
          say("denied", "CTL", "READ");
        } else {
          say_errno("denied", "CTL", errno);
        }
        for (int i = 3; i < argc; i++) {
          char label[16];
          int pid;
          unsigned long long coalition;
          if (sscanf(argv[i], "%15[^:]:%d:%llu", label, &pid, &coalition) == 3) {
            check(label, pid, coalition);
          }
        }
        uint64_t own = resource_coalition(getpid());
        say("id", "OWN", own != 0 ? "answers" : "refused");
        check("OWN", getpid(), own);
        say("END", "c", "done");
        return 0;
      }
      """;

  @Test
  void payloadReadsNoResourceUseAndNoPidListOfAnyCoalition(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path denied = Files.writeString(scratch.resolve("denied"), DECOY);
    Path probe = ServiceRoutes.compile(workspace, "coalition", PROBE);
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(denied));
    String output;
    Optional<Integer> exit;
    try (LaunchdJob job = LaunchdJob.started(scratch, "coalition")) {
      List<String> question = List.of(
          probe.toString(),
          "check",
          denied.toString(),
          target(probe, LAUNCHER, ProcessHandle.current()
              .pid()),
          target(probe, JOB, job.pid())
      );
      String before = TestProcesses.run(question)
          .output();
      ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), question);
      String after = TestProcesses.run(question)
          .output();
      exit = inside.exitCode();
      output = ProcessInfoCells.marked(BEFORE, before) + ProcessInfoCells.marked(INSIDE, inside.output())
          + ProcessInfoCells.marked(AFTER, after);
    }
    System.out.println("[coalitions]\n" + output);

    List<String> phases = List.of(BEFORE, INSIDE, AFTER);
    List<String> outside = List.of(BEFORE, AFTER);
    List<String> every = List.of(LAUNCHER, JOB, OWN);
    List<String> calls = List.of("usage", "pids");
    assertThat(exit)
        .contains(0);
    assertThat(ProcessInfoCells.parsed(output)
        .verdicts())
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("END"), List.of("c"), "done"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("alive", "alive.after"), every, "alive"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("id"), List.of(OWN), "answers"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outside, List.of("denied"), List.of("CTL"), "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("denied"), List.of("CTL"), "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outside, calls, every, "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), calls, every, "errno=1"));
  }

  private static String target(Path probe, String label, long pid) throws IOException {
    String coalition = TestProcesses.run(List.of(probe.toString(), "id", Long.toString(pid)))
        .output();
    return label + ":" + pid + ":" + coalition;
  }
}
