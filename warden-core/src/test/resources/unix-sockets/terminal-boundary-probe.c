#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int probe(const char *operation, const char *path) {
  errno = 0;
  int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
  int open_error = fd < 0 ? errno : 0;
  int result = -1, operation_error = 0;
  pid_t terminal_before = -1, terminal_after = -1;
  if (fd >= 0) {
    terminal_before = tcgetsid(fd);
    errno = 0;
    if (!strcmp(operation, "inject")) {
      char value = 'Z';
      result = ioctl(fd, TIOCSTI, &value);
    } else if (!strcmp(operation, "claim")) {
      result = ioctl(fd, TIOCSCTTY, 0);
    } else if (!strcmp(operation, "query")) {
      const char query[] = "\033[6n";
      result = (int)write(fd, query, sizeof(query) - 1);
    } else {
      close(fd);
      return 64;
    }
    operation_error = result < 0 ? errno : 0;
    terminal_after = tcgetsid(fd);
    close(fd);
  }
  char record[512];
  snprintf(record, sizeof(record), "{\"open\":%d,\"open_errno\":%d,\"result\":%d,\"errno\":%d,"
      "\"pid\":%ld,\"sid\":%ld,\"pgid\":%ld,\"terminal_sid_before\":%ld,\"terminal_sid_after\":%ld}",
      fd >= 0, open_error, result, operation_error, (long)getpid(), (long)getsid(0), (long)getpgrp(),
      (long)terminal_before, (long)terminal_after);
  printf("BOUNDARY %s\n", record);
  FILE *report = fopen("boundary-probe-result.json", "w");
  if (!report) return 72;
  fputs(record, report);
  if (fclose(report)) return 73;
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  alarm(5);
  if (argc != 4) return 64;
  char path[4096];
  if (!strcmp(argv[2], "future")) {
    char gate[4096];
    if (snprintf(gate, sizeof(gate), "%s.ready", argv[3]) >= (int)sizeof(gate)) return 65;
    FILE *ready = fopen(gate, "w");
    if (!ready) return 66;
    fputs("READY", ready);
    fclose(ready);
    FILE *input = NULL;
    for (int attempt = 0; attempt < 300 && !input; attempt++) {
      input = fopen(argv[3], "r");
      if (!input) usleep(10000);
    }
    if (!input || !fgets(path, sizeof(path), input)) return 67;
    fclose(input);
  } else {
    if (strlen(argv[3]) >= sizeof(path)) return 65;
    strcpy(path, argv[3]);
  }
  int control = !strcmp(argv[1], "inject-control");
  if (strcmp(argv[1], "claim") && !control) return probe(argv[1], path);
  if (control) fprintf(stderr, "CONTROL_STAGE parent=%ld before-fork\n", (long)getpid());
  pid_t child = fork();
  if (child < 0) return 68;
  if (!child) {
    alarm(4);
    if (control) fprintf(stderr, "CONTROL_STAGE child=%ld before-setsid\n", (long)getpid());
    if (setsid() < 0) _exit(69);
    if (control) {
      signal(SIGTTOU, SIG_IGN);
      fprintf(stderr, "CONTROL_STAGE child=%ld before-open\n", (long)getpid());
      int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
      fprintf(stderr, "CONTROL_STAGE child=%ld before-TIOCSCTTY fd=%d\n", (long)getpid(), fd);
      if (fd < 0 || ioctl(fd, TIOCSCTTY, 0) < 0) {
        perror("positive control controlling terminal setup");
        _exit(74);
      }
      fprintf(stderr, "CONTROL_STAGE child=%ld before-tcsetpgrp\n", (long)getpid());
      if (tcsetpgrp(fd, getpgrp()) < 0) {
        perror("positive control terminal setup");
        _exit(74);
      }
      fprintf(stderr, "CONTROL_STAGE child=%ld before-inject\n", (long)getpid());
      signal(SIGTTOU, SIG_DFL);
      printf("CONTROL_READY pid=%ld sid=%ld\n", (long)getpid(), (long)getsid(0));
    }
    _exit(probe(control ? "inject" : argv[1], path));
  }
  if (control) fprintf(stderr, "CONTROL_STAGE parent=%ld waiting-child=%ld\n", (long)getpid(), (long)child);
  int status = 0;
  for (int attempt = 0; attempt < 250; attempt++) {
    pid_t waited = waitpid(child, &status, WNOHANG | WUNTRACED);
    if (waited == child && !WIFSTOPPED(status)) return WIFEXITED(status) ? WEXITSTATUS(status) : 71;
    if (waited < 0 && errno != EINTR) return 70;
    if (waited == child && WIFSTOPPED(status)) {
      fprintf(stderr, "probe child stopped pid=%ld signal=%d\n", (long)child, WSTOPSIG(status));
      break;
    }
    usleep(10000);
  }
  fprintf(stderr, "probe child did not finish pid=%ld\n", (long)child);
  kill(child, SIGKILL);
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  return 75;
}
