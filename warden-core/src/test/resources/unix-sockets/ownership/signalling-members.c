#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *records;
static const char *stop;
static time_t until;

static void append(const char *kind, pid_t pid) {
  char line[64];
  int length = snprintf(line, sizeof line, "%s %d\n", kind, (int) pid);
  int descriptor = open(records, O_WRONLY | O_APPEND | O_CREAT, 0600);
  if (descriptor < 0) {
    _exit(20);
  }
  if (write(descriptor, line, (size_t) length) != length) {
    _exit(21);
  }
  close(descriptor);
}

static int ended(void) {
  return access(stop, F_OK) == 0 || time(NULL) >= until;
}

static void leave_the_session(void) {
  if (setsid() < 0) {
    _exit(22);
  }
  signal(SIGHUP, SIG_IGN);
  append("member", getpid());
}

static void continue_until_ended(pid_t other) {
  int continued = 0;
  for (unsigned long round = 0;; round++) {
    if (kill(other, SIGCONT) == 0 && !continued) {
      append("continued", getpid());
      continued = 1;
    }
    if (round % 4096 == 0 && ended()) {
      _exit(0);
    }
  }
}

static void continuing_pair(void) {
  int partner[2];
  if (pipe(partner)) {
    _exit(30);
  }
  pid_t first = fork();
  if (first < 0) {
    _exit(31);
  }
  if (first == 0) {
    close(partner[1]);
    leave_the_session();
    pid_t second;
    if (read(partner[0], &second, sizeof second) != (ssize_t) sizeof second) {
      _exit(32);
    }
    continue_until_ended(second);
  }
  pid_t second = fork();
  if (second < 0) {
    _exit(33);
  }
  if (second == 0) {
    close(partner[0]);
    close(partner[1]);
    leave_the_session();
    continue_until_ended(first);
  }
  if (write(partner[1], &second, sizeof second) != (ssize_t) sizeof second) {
    _exit(34);
  }
  _exit(0);
}

static void stopped_member(void) {
  int ready[2];
  if (pipe(ready)) {
    _exit(40);
  }
  pid_t member = fork();
  if (member < 0) {
    _exit(41);
  }
  if (member == 0) {
    close(ready[0]);
    leave_the_session();
    if (write(ready[1], "R", 1) != 1) {
      _exit(42);
    }
    close(ready[1]);
    while (!ended()) {
      usleep(10000);
    }
    _exit(0);
  }
  close(ready[1]);
  char value;
  if (read(ready[0], &value, 1) != 1) {
    _exit(43);
  }
  if (kill(member, SIGSTOP)) {
    _exit(44);
  }
  int status;
  if (waitpid(member, &status, WUNTRACED) != member || !WIFSTOPPED(status)) {
    _exit(45);
  }
  append("stopped", member);
  _exit(0);
}

static void exec_again(const char *program, unsigned long cycle) {
  if (ended()) {
    _exit(0);
  }
  if (cycle > 0 && cycle % 64 == 0) {
    append("execs", getpid());
  }
  char end[32];
  char next[32];
  snprintf(end, sizeof end, "%lld", (long long) until);
  snprintf(next, sizeof next, "%lu", cycle + 1);
  execl(program, program, "cycle", records, stop, end, next, (char *) NULL);
  _exit(50);
}

static void execing_member(const char *program) {
  pid_t member = fork();
  if (member < 0) {
    _exit(51);
  }
  if (member == 0) {
    leave_the_session();
    exec_again(program, 0);
  }
  _exit(0);
}

static void forking_chain(useconds_t pause) {
  char path[1024];
  int length = snprintf(path, sizeof path, "%s.beat", records);
  if (length < 0 || (size_t) length >= sizeof path) {
    _exit(60);
  }
  int beat = open(path, O_WRONLY | O_CREAT, 0600);
  if (beat < 0) {
    _exit(61);
  }
  pid_t member = fork();
  if (member < 0) {
    _exit(62);
  }
  if (member > 0) {
    _exit(0);
  }
  leave_the_session();
  for (unsigned long link = 1; !ended(); link++) {
    if (link == 50) {
      append("chain", getpid());
    }
    char line[32];
    int written = snprintf(line, sizeof line, "%020lu", link);
    if (pwrite(beat, line, (size_t) written, 0) != written) {
      _exit(63);
    }
    if (pause > 0) {
      usleep(pause);
    }
    pid_t next = fork();
    if (next > 0) {
      _exit(0);
    }
    if (next == 0) {
      setsid();
    }
  }
  _exit(0);
}

int main(int argc, char **argv) {
  if (argc == 6 && !strcmp(argv[1], "cycle")) {
    records = argv[2];
    stop = argv[3];
    until = (time_t) strtoll(argv[4], NULL, 10);
    exec_again(argv[0], strtoul(argv[5], NULL, 10));
  }
  if (argc != 4) {
    return 2;
  }
  records = argv[2];
  stop = argv[3];
  until = time(NULL) + 20;
  pid_t middle = fork();
  if (middle < 0) {
    return 3;
  }
  if (middle == 0) {
    if (!strcmp(argv[1], "pair")) {
      continuing_pair();
    }
    if (!strcmp(argv[1], "stopped")) {
      stopped_member();
    }
    if (!strcmp(argv[1], "exec-loop")) {
      execing_member(argv[0]);
    }
    if (!strncmp(argv[1], "chain-", 6)) {
      forking_chain((useconds_t) strtoul(argv[1] + 6, NULL, 10));
    }
    _exit(4);
  }
  int status;
  if (waitpid(middle, &status, 0) != middle || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return 5;
  }
  append("middle-reaped", middle);
  while (!ended()) {
    usleep(50000);
  }
  return 0;
}
