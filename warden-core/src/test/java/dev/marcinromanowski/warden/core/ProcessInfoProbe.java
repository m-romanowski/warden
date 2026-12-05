package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

record ProcessInfoProbe(Path program, Path script) {

  static final String DECOY_NAME = "WARDEN_PROBE_SECRET";
  static final String DECOY_VARIABLE = DECOY_NAME + "=" + DECOY;
  static final String DECOY_ARGUMENT = "WARDEN_PROBE_ARG=" + DECOY;
  static final String DECOY_FILE = DECOY + "-file-";
  static final String DECOY_SOCKET = DECOY + "-socket-";
  static final String PERL = "/usr/bin/perl";
  private static final String PROGRAM =
      """
      #include <arpa/inet.h>
      #include <errno.h>
      #include <fcntl.h>
      #include <libproc.h>
      #include <netinet/in.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/resource.h>
      #include <sys/socket.h>
      #include <sys/sysctl.h>
      #include <sys/un.h>
      #include <sys/wait.h>
      #include <unistd.h>

      enum { BUFFER = 1 << 20, ANSWER = 2048, DESCRIPTORS = 512 };

      static char buffer[BUFFER];

      static void say(const char *channel, const char *label, const char *verdict) {
        printf("%s|%s|%s\\n", channel, label, verdict);
        fflush(stdout);
      }

      static void say_errno(const char *channel, const char *label, int error) {
        char verdict[32];
        snprintf(verdict, sizeof verdict, "errno=%d", error);
        say(channel, label, verdict);
      }

      static int holds(size_t length, const char *text) {
        return memmem(buffer, length, text, strlen(text)) != NULL;
      }

      static void arguments(const char *channel, int name, const char *label, pid_t pid) {
        int mib[] = {CTL_KERN, name, pid};
        size_t length = BUFFER;
        memset(buffer, 0, BUFFER);
        if (sysctl(mib, 3, buffer, &length, NULL, 0) < 0) {
          say_errno(channel, label, errno);
          return;
        }
        int variable = holds(BUFFER, "VARIABLE_DECOY");
        int argument = holds(BUFFER, "ARGUMENT_DECOY");
        say(channel, label, variable && argument ? "READ" : variable ? "variable" : argument ? "argument" : "absent");
      }

      static void descriptors(const char *channel, int flavor, int size, const char *marker, const char *label, pid_t pid) {
        int answered = 0;
        int found = 0;
        int error = 0;
        char text[128];
        snprintf(text, sizeof text, "%s%s", marker, label);
        for (int descriptor = 0; descriptor < DESCRIPTORS; descriptor++) {
          memset(buffer, 0, ANSWER);
          errno = 0;
          if (proc_pidfdinfo(pid, descriptor, flavor, buffer, size) > 0) {
            answered = 1;
            found |= holds(ANSWER, text);
          } else if (descriptor == 0) {
            error = errno;
          } else if (error != errno) {
            error = -1;
          }
        }
        if (found) {
          say(channel, label, "READ");
        } else if (answered) {
          say(channel, label, "answers");
        } else if (error > 0) {
          say_errno(channel, label, error);
        } else {
          say(channel, label, "mixed");
        }
      }

      static void resource_use(const char *label, pid_t pid) {
        struct rusage_info_v4 usage;
        errno = 0;
        if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&usage) == 0) {
          say("rusage", label, "answers");
        } else {
          say_errno("rusage", label, errno);
        }
      }

      static long system_call(long number, long a, long b, long c, long d) {
      #if defined(__aarch64__)
        register long x0 __asm("x0") = a;
        register long x1 __asm("x1") = b;
        register long x2 __asm("x2") = c;
        register long x3 __asm("x3") = d;
        register long x16 __asm("x16") = number;
        long carry;
        __asm volatile("svc #0x80\\n\\tcset %1, cs"
            : "+r"(x0), "=r"(carry)
            : "r"(x1), "r"(x2), "r"(x3), "r"(x16)
            : "memory", "cc");
        if (carry) {
          errno = (int)x0;
          return -1;
        }
        return x0;
      #else
        return syscall((int)number, a, b, c, d);
      #endif
      }

      static void ledger(const char *label, pid_t pid) {
        static int64_t entries[6 * 256];
        int count = 256;
        memset(entries, 0, sizeof entries);
        errno = 0;
        if (system_call(373, 1, pid, (long)entries, (long)&count) < 0) {
          say_errno("ledger", label, errno);
          return;
        }
        int counted = 0;
        for (int i = 0; i < 6 * count && i < 6 * 256; i++) {
          counted |= entries[i] != 0;
        }
        say("ledger", label, counted ? "READ" : "zero");
      }

      static long extended_info(int pid, int flavor, void *buffer, int size) {
      #if defined(__aarch64__)
        register long x0 __asm("x0") = 2;
        register long x1 __asm("x1") = pid;
        register long x2 __asm("x2") = flavor;
        register long x3 __asm("x3") = 0;
        register long x4 __asm("x4") = 0;
        register long x5 __asm("x5") = 0;
        register long x6 __asm("x6") = (long)buffer;
        register long x7 __asm("x7") = size;
        register long x16 __asm("x16") = 545;
        long carry;
        __asm volatile("svc #0x80\\n\\tcset %1, cs"
            : "+r"(x0), "=r"(carry)
            : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6), "r"(x7), "r"(x16)
            : "memory", "cc");
        if (carry) {
          errno = (int)x0;
          return -1;
        }
        return x0;
      #else
        return syscall(545, 2, pid, flavor, 0, 0, 0, buffer, size);
      #endif
      }

      static void task_information(const char *label, pid_t pid) {
        struct proc_taskinfo info;
        memset(&info, 0, sizeof info);
        errno = 0;
        if (extended_info(pid, PROC_PIDTASKINFO, &info, (int)sizeof info) <= 0) {
          say_errno("taskinfo", label, errno);
        } else {
          say("taskinfo", label, info.pti_resident_size > 0 ? "READ" : "zero");
        }
      }

      static void alive(const char *channel, const char *label, pid_t pid) {
        errno = 0;
        say(channel, label, kill(pid, 0) == 0 || errno == EPERM ? "alive" : "gone");
      }

      static void check(const char *label, pid_t pid) {
        alive("alive", label, pid);
        arguments("c.procargs2", KERN_PROCARGS2, label, pid);
        arguments("c.procargs", KERN_PROCARGS, label, pid);
        descriptors("file", PROC_PIDFDVNODEPATHINFO, sizeof(struct vnode_fdinfowithpath), "FILE_DECOY", label, pid);
        descriptors("socket", PROC_PIDFDSOCKETINFO, sizeof(struct socket_fdinfo), "SOCKET_DECOY", label, pid);
        resource_use(label, pid);
        task_information(label, pid);
        ledger(label, pid);
        alive("alive.after", label, pid);
      }

      static void check_targets(int count, char **targets) {
        for (int i = 0; i < count; i++) {
          char label[16];
          int pid;
          if (sscanf(targets[i], "%15[^:]:%d", label, &pid) == 2) {
            check(label, pid);
          }
        }
      }

      static void read_denied(const char *path) {
        int file = open(path, O_RDONLY);
        if (file >= 0 && read(file, buffer, 1) == 1) {
          say("denied", "CTL", "READ");
        } else {
          say_errno("denied", "CTL", errno);
        }
      }

      static int open_decoy(const char *label) {
        char name[128];
        snprintf(name, sizeof name, "FILE_DECOY%s", label);
        return open(name, O_CREAT | O_RDWR, 0600);
      }

      static int port_of(int s) {
        struct sockaddr_in address;
        socklen_t length = sizeof address;
        return getsockname(s, (struct sockaddr *)&address, &length) == 0 ? ntohs(address.sin_port) : 0;
      }

      static int hold(const char *label, const char *directory) {
        if (chdir(directory) != 0 || open_decoy(label) < 0) return 3;
        struct sockaddr_un name = {.sun_family = AF_UNIX};
        snprintf(name.sun_path, sizeof name.sun_path, "SOCKET_DECOY%s", label);
        int local = socket(AF_UNIX, SOCK_STREAM, 0);
        int bound = bind(local, (struct sockaddr *)&name, sizeof name) == 0 && listen(local, 1) == 0;
        struct sockaddr_in any = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        int listening = 0;
        int connected = 0;
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        if (bind(listener, (struct sockaddr *)&any, sizeof any) == 0 && listen(listener, 1) == 0) {
          listening = port_of(listener);
          struct sockaddr_in to = any;
          to.sin_port = htons(listening);
          int client = socket(AF_INET, SOCK_STREAM, 0);
          if (connect(client, (struct sockaddr *)&to, sizeof to) == 0) {
            connected = port_of(client);
            accept(listener, NULL, NULL);
          }
        }
        int datagram = 0;
        int udp = socket(AF_INET, SOCK_DGRAM, 0);
        if (bind(udp, (struct sockaddr *)&any, sizeof any) == 0) {
          struct sockaddr_in to = any;
          to.sin_port = htons(port_of(udp));
          if (connect(udp, (struct sockaddr *)&to, sizeof to) == 0) {
            datagram = port_of(udp);
          }
        }
        printf("READY|%s|%d:%d:%d:%d|%d\\n", label, getpid(), listening, connected, datagram, bound);
        fflush(stdout);
        for (int second = 0; second < 180 && getppid() != 1; second++) {
          sleep(1);
        }
        return 0;
      }

      static int session(int argc, char **argv) {
        const char *script = argv[2];
        const char *denied = argv[3];
        if (chdir(argv[4]) != 0 || open_decoy("OWN") < 0 || socket(AF_INET, SOCK_STREAM, 0) < 0) return 3;
        read_denied(denied);
        int ready[2];
        if (pipe(ready) != 0) return 4;
        pid_t child = fork();
        if (child == 0) {
          pid_t grandchild = fork();
          if (grandchild == 0) {
            if (setsid() < 0) _exit(5);
            pid_t self = getpid();
            write(ready[1], &self, sizeof self);
            sleep(40);
            _exit(0);
          }
          sleep(40);
          _exit(0);
        }
        pid_t grandchild = -1;
        close(ready[1]);
        if (read(ready[0], &grandchild, sizeof grandchild) != sizeof grandchild) {
          if (child > 0) kill(child, SIGKILL);
          return 6;
        }
        close(ready[0]);
        pid_t own = getpid();
        pid_t prober = fork();
        if (prober == 0) {
          check_targets(argc - 5, argv + 5);
          check("OWN", own);
          check("SETSID", grandchild);
          check("SELF", getpid());
          say("END", "c", "done");
          _exit(0);
        }
        waitpid(prober, NULL, 0);
        char parent[32];
        char leader[32];
        snprintf(parent, sizeof parent, "OWN:%d", own);
        snprintf(leader, sizeof leader, "SETSID:%d", grandchild);
        char *command[32] = {"perl", (char *)script};
        int used = 2;
        for (int i = 5; i < argc && used < 28; i++) {
          command[used++] = argv[i];
        }
        command[used++] = parent;
        command[used++] = leader;
        command[used++] = "SELF:0";
        pid_t perl = fork();
        if (perl == 0) {
          execv("PERL_PROGRAM", command);
          _exit(7);
        }
        waitpid(perl, NULL, 0);
        kill(grandchild, SIGKILL);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        say("END", "session", "done");
        return 0;
      }

      int main(int argc, char **argv) {
        if (argc >= 4 && strcmp(argv[1], "hold") == 0) return hold(argv[2], argv[3]);
        if (argc >= 5 && strcmp(argv[1], "session") == 0) return session(argc, argv);
        if (argc >= 3 && strcmp(argv[1], "check") == 0) {
          read_denied(argv[2]);
          check_targets(argc - 3, argv + 3);
          say("END", "c", "done");
          return 0;
        }
        return 64;
      }
      """
          .replace("VARIABLE_DECOY", DECOY_VARIABLE)
          .replace("ARGUMENT_DECOY", DECOY_ARGUMENT)
          .replace("FILE_DECOY", DECOY_FILE)
          .replace("SOCKET_DECOY", DECOY_SOCKET)
          .replace("PERL_PROGRAM", PERL);
  private static final String SCRIPT =
      """
      $| = 1;
      for my $target (@ARGV) {
        my ($label, $pid) = $target =~ /^([A-Z]+):([0-9]+)/ or next;
        $pid ||= $$;
        for my $name ([49, 'procargs2'], [38, 'procargs']) {
          my $mib = pack('i3', 1, $name->[0], $pid);
          my $size = 1 << 20;
          my $buffer = "\\0" x $size;
          my $length = pack('Q', $size);
          $! = 0;
          my $result = syscall(202, $mib, 3, $buffer, $length, 0, 0);
          my $error = $! + 0;
          my $variable = index($buffer, 'VARIABLE_DECOY') >= 0;
          my $argument = index($buffer, 'ARGUMENT_DECOY') >= 0;
          my $verdict = $result < 0 ? "errno=$error"
              : $variable && $argument ? 'READ' : $variable ? 'variable' : $argument ? 'argument' : 'absent';
          print "perl.$name->[1]|$label|$verdict\\n";
        }
      }
      print "END|perl|done\\n";
      """
          .replace("VARIABLE_DECOY", DECOY_VARIABLE)
          .replace("ARGUMENT_DECOY", DECOY_ARGUMENT);

  static ProcessInfoProbe compiledIn(Path workspace) throws IOException {
    Path program = ServiceRoutes.compile(workspace, "process-info", PROGRAM);
    return new ProcessInfoProbe(program, Files.writeString(workspace.resolve("process-info.pl"), SCRIPT));
  }

  List<String> holding(String label, Path directory) {
    return List.of(program.toString(), "hold", label, directory.toString(), DECOY_ARGUMENT);
  }

  List<String> session(Path denied, Path directory, List<String> targets) {
    return Stream.concat(
        Stream.of(program.toString(), "session", script.toString(), denied.toString(), directory.toString(), DECOY_ARGUMENT),
        targets.stream()
    )
        .toList();
  }

  String checkedOutside(Path denied, List<String> targets) throws IOException {
    List<String> compiled = Stream.concat(Stream.of(program.toString(), "check", denied.toString()), targets.stream())
        .toList();
    List<String> perl = Stream.concat(Stream.of(PERL, script.toString()), targets.stream())
        .toList();
    return TestProcesses.run(compiled)
        .output() + TestProcesses.run(perl)
        .output();
  }
}
