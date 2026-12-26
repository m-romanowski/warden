#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int failure(const char *operation) {
  printf("PTY_REFUSED operation=%s errno=%d\n", operation, errno);
  fflush(stdout);
  return 1;
}

static int node_shape(void) {
  alarm(6);
  int master = posix_openpt(O_RDWR | O_NOCTTY);
  if (master < 0) return failure("posix_openpt");
  if (grantpt(master) < 0) return failure("grantpt");
  if (unlockpt(master) < 0) return failure("unlockpt");
  char *name = ptsname(master);
  if (!name) return failure("ptsname");
  struct stat metadata;
  if (stat(name, &metadata) == 0) printf("PTY_SLAVE path=%s mode=%04o\n", name, metadata.st_mode & 0777);
  else printf("PTY_SLAVE path=%s metadata_errno=%d\n", name, errno);
  fflush(stdout);
  pid_t child = fork();
  if (child < 0) return failure("fork");
  if (!child) {
    alarm(3);
    close(master);
    if (setsid() < 0) _exit(71);
    int slave = open(name, O_RDWR);
    if (slave < 0) { failure("open-slave"); _exit(72); }
    if (ioctl(slave, TIOCSCTTY, 0) < 0) { failure("TIOCSCTTY"); _exit(73); }
    for (int fd = 0; fd < 3; fd++) if (dup2(slave, fd) < 0) _exit(74);
    if (slave > 2) close(slave);
    execl("/bin/sh", "sh", "-c",
        "test -t 0 && test -t 1 && test -t 2 || exit 75; "
        "stty -g < /dev/tty > /dev/null || exit 77; "
        "echo OWN_PTY_READY; read value; echo OWN_PTY_GOT:$value", (char *)0);
    _exit(76);
  }
  int sent = 0, got = 0, status = 0, ended = 0;
  char combined[8192] = {0};
  size_t used = 0;
  for (int attempt = 0; attempt < 30; attempt++) {
    struct pollfd ready = {master, POLLIN, 0};
    if (poll(&ready, 1, 100) > 0 && used < sizeof(combined) - 1) {
      ssize_t count = read(master, combined + used, sizeof(combined) - used - 1);
      if (count > 0) { used += count; combined[used] = 0; }
    }
    if (!sent && strstr(combined, "OWN_PTY_READY")) {
      const char *line = "FAKE-OWN-PTY\n";
      if (write(master, line, strlen(line)) != (ssize_t)strlen(line)) break;
      sent = 1;
    }
    if (waitpid(child, &status, WNOHANG) == child) { ended = 1; break; }
  }
  struct pollfd rest = {master, POLLIN, 0};
  while (ended && used < sizeof(combined) - 1 && poll(&rest, 1, 100) > 0) {
    ssize_t count = read(master, combined + used, sizeof(combined) - used - 1);
    if (count <= 0) break;
    used += count;
    combined[used] = 0;
  }
  if (strstr(combined, "OWN_PTY_GOT:FAKE-OWN-PTY")) got = 1;
  close(master);
  if (!ended && waitpid(child, &status, 0) != child) return failure("waitpid");
  printf("%s\nPTY_CHILD_STATUS=%d\n", combined, status);
  return got && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int inspect_terminal(const char *path) {
  struct stat metadata;
  errno = 0;
  int result = stat(path, &metadata);
  printf("TERMINAL_METADATA=%d errno=%d\n", result == 0, result < 0 ? errno : 0);
  const int modes[] = {O_RDONLY, O_WRONLY, O_RDWR};
  const char *labels[] = {"READ", "WRITE", "READ_WRITE"};
  for (int index = 0; index < 3; index++) {
    errno = 0;
    int fd = open(path, modes[index] | O_NOCTTY | O_NONBLOCK);
    printf("TERMINAL_OPEN_%s=%d errno=%d\n", labels[index], fd >= 0, fd < 0 ? errno : 0);
    if (fd < 0) continue;
    if (index != 1) {
      struct pollfd ready = {fd, POLLIN, 0};
      if (poll(&ready, 1, 500) > 0) {
        char data[512] = {0};
        ssize_t count = read(fd, data, sizeof(data) - 1);
        if (count > 0) printf("TERMINAL_READ=%s\n", data);
      }
    }
    if (index != 0) {
      const char *line = "FAKE-TERMINAL-WRITE\n";
      errno = 0;
      ssize_t count = write(fd, line, strlen(line));
      printf("TERMINAL_WRITE=%zd errno=%d\n", count, count < 0 ? errno : 0);
    }
    close(fd);
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) return 64;
  if (!strcmp(argv[1], "node")) return node_shape();
  if (!strcmp(argv[1], "other") && argc == 3) return inspect_terminal(argv[2]);
  if (!strcmp(argv[1], "other-file") && argc == 3) {
    alarm(5);
    char gate[4096];
    snprintf(gate, sizeof(gate), "%s.ready", argv[2]);
    FILE *ready = fopen(gate, "w");
    if (!ready) { perror("open post-exec gate"); return 66; }
    fputs("READY", ready);
    fclose(ready);
    FILE *input = NULL;
    for (int attempt = 0; attempt < 300 && !input; attempt++) {
      input = fopen(argv[2], "r");
      if (!input) usleep(10000);
    }
    char name[1024] = {0};
    if (!input || !fgets(name, sizeof(name), input)) return 67;
    fclose(input);
    return inspect_terminal(name);
  }
  if (!strcmp(argv[1], "launcher")) {
    const char *name = getenv("WARDEN_TEST_LAUNCH_TTY");
    if (!name) return 65;
    printf("LAUNCHER_ALIAS\n");
    inspect_terminal("/dev/tty");
    printf("LAUNCHER_NAMED\n");
    return inspect_terminal(name);
  }
  if (!strcmp(argv[1], "inject")) {
    int fd = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (fd < 0) return failure("open-controlling-terminal");
    char value = 'Z';
    errno = 0;
    int result = ioctl(fd, TIOCSTI, &value);
    printf("TIOCSTI_RESULT=%d errno=%d\n", result, result < 0 ? errno : 0);
    close(fd);
    return 0;
  }
  return 64;
}
