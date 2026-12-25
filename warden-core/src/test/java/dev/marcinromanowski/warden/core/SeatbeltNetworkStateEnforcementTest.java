package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ProcessInfoHost.AFTER;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.BEFORE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.INSIDE;
import static dev.marcinromanowski.warden.core.ProcessInfoHost.SIBLING;
import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltNetworkStateEnforcementTest {

  private static final String SECOND_SIBLING = "SEC";
  private static final List<String> NON_EMPTY = List.of(
      "kern.skywalk.stats.net_if",
      "net.cfil.active_count",
      "net.cfil.stats",
      "debug.bpf_bufsize"
  );
  private static final List<String> ANSWERING = List.of(
      "kern.skywalk.stats.flow_owner",
      "kern.skywalk.stats.flow_route",
      "kern.skywalk.stats.flow_switch",
      "net.cfil.sock_list",
      "debug.bpf_stats"
  );
  private static final List<String> ASKING_FOR_ARGUMENTS = List.of("kern.memacct");
  private static final List<String> STAYING_OPEN = List.of(
      "kern.skywalk.features",
      "net.link.generic.system.ifcount",
      "net.inet.tcp.mssdflt"
  );
  private static final List<String> CONTROL = List.of("CTL");
  private static final String PROBE =
      """
      #include <errno.h>
      #include <fcntl.h>
      #include <ifaddrs.h>
      #include <net/if.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/sysctl.h>
      #include <unistd.h>

      enum { BITMAP = 8192, BUFFER = 1 << 20 };

      static unsigned char *buffer;

      static void say(const char *channel, const char *label, const char *verdict) {
        printf("%s|%s|%s\\n", channel, label, verdict);
        fflush(stdout);
      }

      static void say_errno(const char *channel, const char *label, int error) {
        char verdict[32];
        snprintf(verdict, sizeof verdict, "errno=%d", error);
        say(channel, label, verdict);
      }

      static void used_ports(int flag, const int *ports, int count) {
        int mib[CTL_MAXNAME];
        size_t depth = CTL_MAXNAME - 3;
        char channel[32];
        snprintf(channel, sizeof channel, "ports flag=%d", flag);
        if (sysctlnametomib("net.link.generic.system.get_ports_used", mib, &depth) != 0) {
          say(channel, "lo0", "unresolved");
          return;
        }
        mib[depth] = (int)if_nametoindex("lo0");
        mib[depth + 1] = 0;
        mib[depth + 2] = flag;
        size_t length = BITMAP;
        memset(buffer, 0, BITMAP);
        errno = 0;
        if (sysctl(mib, (u_int)depth + 3, buffer, &length, NULL, 0) != 0) {
          say_errno(channel, "lo0", errno);
          return;
        }
        int held = 0;
        for (int i = 0; i < count; i++) {
          held += ports[i] / 8 < (int)length && (buffer[ports[i] / 8] >> (ports[i] & 7) & 1);
        }
        char verdict[32];
        snprintf(verdict, sizeof verdict, "held=%d", held);
        say(channel, "lo0", verdict);
      }

      static void ask(const char *name) {
        size_t length = BUFFER;
        errno = 0;
        if (sysctlbyname(name, buffer, &length, NULL, 0) != 0) {
          say_errno(name, "SYS", errno);
          return;
        }
        say(name, "SYS", "answers");
        say(name, "LEN", length > 0 ? "some" : "none");
      }

      int main(int argc, char **argv) {
        if (argc < 5) return 64;
        buffer = malloc(BUFFER);
        char first;
        int file = open(argv[1], O_RDONLY);
        if (file >= 0 && read(file, &first, 1) == 1) {
          say("denied", "CTL", "READ");
        } else {
          say_errno("denied", "CTL", errno);
        }
        int ports[6];
        int pids[2];
        char labels[2][16];
        for (int i = 0; i < 2; i++) {
          int *of = ports + 3 * i;
          if (sscanf(argv[2 + i], "%15[^:]:%d:%d:%d:%d", labels[i], &pids[i], &of[0], &of[1], &of[2]) != 5) return 65;
          if (of[0] == 0 || of[1] == 0 || of[2] == 0) return 66;
        }
        used_ports(0, ports, 6);
        used_ports(1, ports, 6);
        for (int i = 4; i < argc; i++) {
          ask(argv[i]);
        }
        struct ifaddrs *interfaces = NULL;
        say("interfaces", "CTL", getifaddrs(&interfaces) == 0 && interfaces != NULL ? "READ" : "absent");
        for (int i = 0; i < 2; i++) {
          errno = 0;
          say("alive", labels[i], kill(pids[i], 0) == 0 || errno == EPERM ? "alive" : "gone");
        }
        say("END", "c", "done");
        return 0;
      }
      """;

  @Test
  void payloadReadsNoPortBitmapAndNoFlowFilterOrCaptureStateOfTheKernel(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    Path denied = Files.writeString(outside.resolve("denied"), DECOY);
    ProcessInfoProbe holder = ProcessInfoProbe.compiledIn(workspace);
    Path probe = ServiceRoutes.compile(workspace, "network-state", PROBE);
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(denied));
    String output;
    Optional<Integer> exit;
    try (
        ProcessInfoTarget first = ProcessInfoTarget.started(outside, holder.holding(SIBLING, outside));
        ProcessInfoTarget second = ProcessInfoTarget.started(outside, holder.holding(SECOND_SIBLING, outside))
    ) {
      List<String> question = Stream.of(
          List.of(probe.toString(), denied.toString(), first.token(), second.token()),
          NON_EMPTY,
          ANSWERING,
          ASKING_FOR_ARGUMENTS,
          STAYING_OPEN
      )
          .flatMap(List::stream)
          .toList();
      String before = TestProcesses.run(question)
          .output();
      ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), question);
      String after = TestProcesses.run(question)
          .output();
      exit = inside.exitCode();
      output = ProcessInfoCells.marked(BEFORE, before) + ProcessInfoCells.marked(INSIDE, inside.output())
          + ProcessInfoCells.marked(AFTER, after);
    }
    System.out.println("[network state]\n" + output);

    List<String> phases = List.of(BEFORE, INSIDE, AFTER);
    List<String> outsidePhases = List.of(BEFORE, AFTER);
    List<String> bitmaps = List.of("ports flag=0", "ports flag=1");
    List<String> refused = Stream.concat(NON_EMPTY.stream(), ANSWERING.stream())
        .toList();
    Map<String, String> verdicts = ProcessInfoCells.parsed(output)
        .verdicts();
    assertThat(exit)
        .contains(0);
    assertThat(verdicts)
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("END"), List.of("c"), "done"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("alive"), List.of(SIBLING, SECOND_SIBLING), "alive"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("interfaces"), CONTROL, "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, STAYING_OPEN, List.of("SYS"), "answers"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, List.of("denied"), CONTROL, "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("denied"), CONTROL, "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, bitmaps, List.of("lo0"), "held=6"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, refused, List.of("SYS"), "answers"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, NON_EMPTY, List.of("LEN"), "some"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), bitmaps, List.of("lo0"), "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), refused, List.of("SYS"), "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, ASKING_FOR_ARGUMENTS, List.of("SYS"), "errno=22"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), ASKING_FOR_ARGUMENTS, List.of("SYS"), "errno=1"));
  }
}
