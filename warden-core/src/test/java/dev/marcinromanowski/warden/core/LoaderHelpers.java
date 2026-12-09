package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

final class LoaderHelpers {

  private static final String BLOCK_AT_THREE =
      """
      #define _GNU_SOURCE
      #include <fcntl.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/mman.h>
      #include <unistd.h>

      static int gate_at_four(const char *how) {
        int given;
        if (!strcmp(how, "closed")) {
          close(4);
          return 0;
        }
        if (!strcmp(how, "directory")) {
          given = open("/", O_RDONLY);
        } else if (!strcmp(how, "input")) {
          given = dup(0);
          int null = open("/dev/null", O_RDONLY);
          dup2(null, 0);
          close(null);
        } else {
          int ends[2];
          if (pipe(ends)) {
            return 95;
          }
          if (!strcmp(how, "byte") && write(ends[1], "X", 1) != 1) {
            return 96;
          }
          if (strcmp(how, "held")) {
            close(ends[1]);
          }
          given = ends[0];
        }
        if (given < 0) {
          return 97;
        }
        if (given != 4) {
          dup2(given, 4);
          close(given);
        }
        return 0;
      }

      int main(int argc, char **argv) {
        int given = -1;
        static char bytes[4 << 20];
        if (argc < 6) {
          return 90;
        }
        if (!strcmp(argv[1], "closed")) {
          close(3);
        } else if (!strcmp(argv[1], "null")) {
          given = open("/dev/null", O_RDWR);
        } else if (!strcmp(argv[1], "pipe")) {
          int ends[2];
          if (pipe(ends)) {
            return 91;
          }
          given = ends[0];
        } else if (!strcmp(argv[1], "file")) {
          given = open(argv[3], O_RDONLY);
        } else {
          int from = open(argv[3], O_RDONLY);
          ssize_t size = read(from, bytes, sizeof bytes);
          close(from);
          given = memfd_create("row", MFD_ALLOW_SEALING);
          if (given < 0 || write(given, bytes, (size_t) size) != size) {
            return 92;
          }
          int seals = atoi(argv[2]);
          if (seals && fcntl(given, F_ADD_SEALS, seals)) {
            return 93;
          }
        }
        if (given >= 0 && given != 3) {
          dup2(given, 3);
          close(given);
        }
        int gated = gate_at_four(argv[4]);
        if (gated) {
          return gated;
        }
        execv(argv[5], argv + 5);
        return 94;
      }
      """;

  private static final String REFUSING =
      """
      #include <errno.h>
      #include <linux/audit.h>
      #include <linux/filter.h>
      #include <linux/seccomp.h>
      #include <stddef.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/prctl.h>
      #include <sys/syscall.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        if (argc < 7) {
          return 90;
        }
        unsigned number = strcmp(argv[1], "memfd_create") == 0 ? __NR_memfd_create
            : strcmp(argv[1], "fcntl") == 0 ? __NR_fcntl
            : strcmp(argv[1], "write") == 0 ? __NR_write
            : strcmp(argv[1], "prlimit64") == 0 ? __NR_prlimit64
            : strcmp(argv[1], "rt_sigaction") == 0 ? __NR_rt_sigaction
            : strcmp(argv[1], "setpgid") == 0 ? __NR_setpgid
            : strcmp(argv[1], "openat") == 0 ? __NR_openat : __NR_close_range;
        unsigned error = (unsigned) atoi(argv[2]);
        unsigned argument = (unsigned) atoi(argv[3]);
        unsigned value = (unsigned) strtoul(argv[5], 0, 0);
        int bits = strcmp(argv[4], "bits") == 0;
        struct sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, number, 0, 4),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args) + argument * 8),
            BPF_STMT(BPF_ALU | BPF_AND | BPF_K, bits ? value : 0xffffffff),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | error),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog program = {sizeof filter / sizeof filter[0], filter};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
          return 91;
        }
        execv(argv[6], argv + 6);
        return 94;
      }
      """;

  private static final String LIMITED =
      """
      #define _GNU_SOURCE
      #include <fcntl.h>
      #include <signal.h>
      #include <stdlib.h>
      #include <sys/resource.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        if (argc < 4) {
          return 90;
        }
        struct rlimit limit;
        getrlimit(RLIMIT_FSIZE, &limit);
        limit.rlim_cur = strtoul(argv[1], 0, 0);
        if (atol(argv[2]) >= 0) {
          limit.rlim_max = strtoul(argv[2], 0, 0);
        }
        if (setrlimit(RLIMIT_FSIZE, &limit)) {
          return 91;
        }
        dup2(1, 7);
        dup2(1, 9);
        execv(argv[3], argv + 3);
        return 94;
      }
      """;

  private static final String REPORTING =
      """
      #define _GNU_SOURCE
      #include <dirent.h>
      #include <fcntl.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/resource.h>
      #include <sys/stat.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        for (int at = 0; at < argc; at++) {
          printf("argument %s\\n", argv[at]);
        }
        static char given[1 << 16];
        int environment = open("/proc/self/environ", O_RDONLY);
        ssize_t size = read(environment, given, sizeof given - 1);
        close(environment);
        for (ssize_t at = 0; at < size; at += (ssize_t) strlen(given + at) + 1) {
          printf("environment %s\\n", given + at);
        }
        struct rlimit limit;
        getrlimit(RLIMIT_FSIZE, &limit);
        struct sigaction action;
        sigaction(SIGXFSZ, 0, &action);
        printf("limit %ld ignored %d\\n", limit.rlim_cur == RLIM_INFINITY ? -1L : (long) limit.rlim_cur, action.sa_handler == SIG_IGN);
        printf("seals %d\\n", fcntl(3, F_GET_SEALS) & 15);
        printf("unexecutable %d\\n", (fcntl(3, F_GET_SEALS) >> 5) & 1);
        char link[128];
        ssize_t named = readlink("/proc/self/fd/3", link, sizeof link - 1);
        link[named > 0 ? named : 0] = 0;
        printf("link %s\\n", link);
        struct stat gate;
        printf("gate fifo %d nonblocking %d\\n", fstat(4, &gate) == 0 && S_ISFIFO(gate.st_mode), (fcntl(4, F_GETFL) & O_NONBLOCK) != 0);
        named = readlink("/proc/self/fd/4", link, sizeof link - 1);
        link[named > 0 ? named : 0] = 0;
        printf("gate-link %s\\n", link);
        int open = 0;
        for (int at = 0; at < 1024; at++) {
          open += fcntl(at, F_GETFD) != -1;
        }
        printf("open %d\\n", open);
        unsigned long header[2] = {0, 0};
        if (pread(3, header, sizeof header, 0) != sizeof header) {
          return 80;
        }
        struct stat status;
        fstat(3, &status);
        printf("length %lu count %lu size %ld\\n", header[0], header[1], (long) status.st_size);
        char *block = malloc(header[0] + 1);
        if (pread(3, block, header[0], sizeof header) != (ssize_t) header[0]) {
          return 81;
        }
        for (size_t at = 0; at < header[0]; at += strlen(block + at) + 1) {
          printf("entry %s\\n", block + at);
        }
        return 0;
      }
      """;

  private LoaderHelpers() {
  }

  static Path blockAtThree(Path directory) throws IOException {
    return compiled(directory, "block-at-three", BLOCK_AT_THREE);
  }

  static Path refusing(Path directory) throws IOException {
    return compiled(directory, "refusing", REFUSING);
  }

  static Path limited(Path directory) throws IOException {
    return compiled(directory, "limited", LIMITED);
  }

  static Path reporting(Path directory) throws IOException {
    return compiled(directory, "reporting", REPORTING);
  }

  private static Path compiled(Path directory, String name, String source) throws IOException {
    return ServiceRoutes.compile(Files.createDirectories(directory), name, source);
  }
}
