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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltSocketListEnforcementTest {

  private static final List<String> LISTS_NAMING_THE_DECOY = List.of(
      "net.local.stream.pcblist",
      "net.local.stream.pcblist64",
      "net.local.stream.pcblist_n",
      "net.inet.tcp.pcblist",
      "net.inet.tcp.pcblist64",
      "net.inet.tcp.pcblist_n",
      "net.inet.udp.pcblist",
      "net.inet.udp.pcblist64",
      "net.inet.udp.pcblist_n"
  );
  private static final List<String> OTHER_LISTS = List.of(
      "net.local.dgram.pcblist",
      "net.inet.raw.pcblist_n",
      "net.systm.kctl.pcblist"
  );
  private static final List<String> CALLS = List.of("name", "mib");
  private static final List<String> CONTROL = List.of("CTL");
  private static final String PROBE =
      """
      #include <arpa/inet.h>
      #include <errno.h>
      #include <fcntl.h>
      #include <ifaddrs.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/sysctl.h>
      #include <unistd.h>

      enum { BUFFER = 4 << 20, NAMES = 24 };

      static char *buffer;
      static char local[128];
      static uint16_t tcp[2];
      static uint16_t tcp_back[2];
      static uint16_t udp[2];

      static void say(const char *channel, const char *label, const char *verdict) {
        printf("%s|%s|%s\\n", channel, label, verdict);
        fflush(stdout);
      }

      static void say_errno(const char *channel, const char *label, int error) {
        char verdict[32];
        snprintf(verdict, sizeof verdict, "errno=%d", error);
        say(channel, label, verdict);
      }

      static int holds(size_t length, const void *bytes, size_t size) {
        return memmem(buffer, length, bytes, size) != NULL;
      }

      static void judge(const char *name, const char *call, int result, size_t length) {
        char channel[96];
        snprintf(channel, sizeof channel, "%s %s", name, call);
        if (result < 0) {
          say_errno(channel, "SIB", errno);
          return;
        }
        int found = strncmp(name, "net.local", 9) == 0 ? holds(length, local, strlen(local))
            : strncmp(name, "net.inet.tcp", 12) == 0 ? holds(length, tcp, sizeof tcp) || holds(length, tcp_back, sizeof tcp_back)
            : strncmp(name, "net.inet.udp", 12) == 0 ? holds(length, udp, sizeof udp) : 0;
        say(channel, "SIB", found ? "READ" : "absent");
      }

      static void list(const char *name) {
        size_t length = BUFFER;
        memset(buffer, 0, BUFFER);
        errno = 0;
        int result = sysctlbyname(name, buffer, &length, NULL, 0);
        judge(name, "name", result, length);
        int mib[CTL_MAXNAME];
        size_t depth = CTL_MAXNAME;
        errno = 0;
        if (sysctlnametomib(name, mib, &depth) != 0) {
          say("mib", name, "unresolved");
          return;
        }
        length = BUFFER;
        memset(buffer, 0, BUFFER);
        errno = 0;
        result = sysctl(mib, (u_int)depth, buffer, &length, NULL, 0);
        judge(name, "mib", result, length);
      }

      int main(int argc, char **argv) {
        char label[16];
        int pid;
        int listening;
        int connected;
        int datagram;
        if (argc < 4 || sscanf(argv[2], "%15[^:]:%d:%d:%d:%d", label, &pid, &listening, &connected, &datagram) != 5) return 64;
        if (listening == 0 || connected == 0 || datagram == 0) return 65;
        buffer = malloc(BUFFER);
        snprintf(local, sizeof local, "SOCKET_DECOY%s", label);
        tcp[0] = tcp_back[1] = htons(listening);
        tcp[1] = tcp_back[0] = htons(connected);
        udp[0] = udp[1] = htons(datagram);
        char first;
        int file = open(argv[1], O_RDONLY);
        if (file >= 0 && read(file, &first, 1) == 1) {
          say("denied", "CTL", "READ");
        } else {
          say_errno("denied", "CTL", errno);
        }
        for (int i = 3; i < argc; i++) {
          list(argv[i]);
        }
        struct ifaddrs *interfaces = NULL;
        say("interfaces", "CTL", getifaddrs(&interfaces) == 0 && interfaces != NULL ? "READ" : "absent");
        int segment = 0;
        size_t length = sizeof segment;
        say("segment", "CTL", sysctlbyname("net.inet.tcp.mssdflt", &segment, &length, NULL, 0) == 0 && segment > 0 ? "READ" : "absent");
        errno = 0;
        say("alive", label, kill(pid, 0) == 0 || errno == EPERM ? "alive" : "gone");
        say("END", "lists", "done");
        return 0;
      }
      """
          .replace("SOCKET_DECOY", ProcessInfoProbe.DECOY_SOCKET);

  @Test
  void payloadReadsNoSocketListThatNamesSocketsOfOtherProcessesOutside(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    Path denied = Files.writeString(outside.resolve("denied"), DECOY);
    ProcessInfoProbe holder = ProcessInfoProbe.compiledIn(workspace);
    Path probe = ServiceRoutes.compile(workspace, "socket-lists", PROBE);
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(denied));
    String output;
    Optional<Integer> exit;
    try (ProcessInfoTarget sibling = ProcessInfoTarget.started(outside, holder.holding(SIBLING, outside))) {
      List<String> question = new ArrayList<>(List.of(probe.toString(), denied.toString(), sibling.token()));
      question.addAll(LISTS_NAMING_THE_DECOY);
      question.addAll(OTHER_LISTS);
      String before = TestProcesses.run(question)
          .output();
      ServiceRouteOutcome inside = ServiceRoutes.launch(workspace, rules, List.of(), ServiceRoutes.noEnvironment(), question);
      String after = TestProcesses.run(question)
          .output();
      exit = inside.exitCode();
      output = ProcessInfoCells.marked(BEFORE, before) + ProcessInfoCells.marked(INSIDE, inside.output())
          + ProcessInfoCells.marked(AFTER, after);
    }
    System.out.println("[socket lists]\n" + output);

    List<String> phases = List.of(BEFORE, INSIDE, AFTER);
    List<String> outsidePhases = List.of(BEFORE, AFTER);
    List<String> sibling = List.of(SIBLING);
    Map<String, String> verdicts = ProcessInfoCells.parsed(output)
        .verdicts();
    assertThat(exit)
        .contains(0);
    assertThat(verdicts)
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("END"), List.of("lists"), "done"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("alive"), sibling, "alive"))
        .containsAllEntriesOf(ProcessInfoCells.expected(phases, List.of("interfaces", "segment"), CONTROL, "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, List.of("denied"), CONTROL, "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), List.of("denied"), CONTROL, "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, channels(LISTS_NAMING_THE_DECOY), sibling, "READ"))
        .containsAllEntriesOf(ProcessInfoCells.expected(outsidePhases, channels(OTHER_LISTS), sibling, "absent"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), channels(LISTS_NAMING_THE_DECOY), sibling, "errno=1"))
        .containsAllEntriesOf(ProcessInfoCells.expected(List.of(INSIDE), channels(OTHER_LISTS), sibling, "errno=1"));
  }

  private static List<String> channels(List<String> lists) {
    return lists.stream()
        .flatMap(list -> CALLS.stream()
            .map(call -> list + " " + call))
        .toList();
  }
}
