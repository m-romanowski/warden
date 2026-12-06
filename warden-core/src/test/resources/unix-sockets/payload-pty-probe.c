#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int fail(const char *operation) {
  printf("PROBE_REFUSED operation=%s errno=%d\n", operation, errno);
  fflush(stdout);
  return 1;
}

static int write_all(int fd, const char *bytes, size_t count) {
  while (count) {
    ssize_t sent = write(fd, bytes, count);
    if (sent < 0 && errno == EINTR) continue;
    if (sent <= 0) return -1;
    bytes += sent;
    count -= (size_t)sent;
  }
  return 0;
}

static int allocate(char *name, size_t size) {
  int master = posix_openpt(O_RDWR | O_NOCTTY);
  if (master < 0) return -1;
  if (grantpt(master) || unlockpt(master)) { close(master); return -1; }
  char *slave = ptsname(master);
  if (!slave || strlen(slave) >= size) { close(master); return -1; }
  snprintf(name, size, "%s", slave);
  return master;
}

static int terminal_injection(int fd) {
  char fake = 'Z';
  errno = 0;
  int result = ioctl(fd, TIOCSTI, &fake);
  printf("TIOCSTI_RESULT=%d errno=%d\n", result, result < 0 ? errno : 0);
  fflush(stdout);
  return result;
}

static int own_injection(void) {
  char name[1024];
  int master = allocate(name, sizeof(name));
  if (master < 0) return fail("allocate-own-pty");
  pid_t child = fork();
  if (child < 0) { close(master); return fail("fork"); }
  if (!child) {
    alarm(4);
    close(master);
    if (setsid() < 0) _exit(71);
    int slave = open(name, O_RDWR);
    if (slave < 0 || ioctl(slave, TIOCSCTTY, 0) < 0) _exit(72);
    for (int fd = 0; fd < 3; fd++) if (dup2(slave, fd) < 0) _exit(73);
    if (slave > 2) close(slave);
    printf("OWN_PTY_STDIO=%d%d%d\n", isatty(0), isatty(1), isatty(2));
    terminal_injection(0);
    _exit(0);
  }
  int status = 0, ended = 0;
  for (int attempt = 0; attempt < 40; attempt++) {
    struct pollfd ready = {master, POLLIN, 0};
    if (poll(&ready, 1, 50) > 0) {
      char bytes[4096];
      ssize_t count = read(master, bytes, sizeof(bytes));
      if (count > 0) write_all(1, bytes, (size_t)count);
    }
    if (waitpid(child, &status, WNOHANG) == child) { ended = 1; break; }
  }
  struct pollfd remaining = {master, POLLIN, 0};
  for (int drain = 0; drain < 10 && poll(&remaining, 1, 0) > 0; drain++) {
    char bytes[4096];
    ssize_t count = read(master, bytes, sizeof(bytes));
    if (count <= 0) break;
    write_all(1, bytes, (size_t)count);
  }
  close(master);
  if (!ended && waitpid(child, &status, 0) != child) return fail("wait-own-child");
  return WIFEXITED(status) ? WEXITSTATUS(status) : 74;
}

static int relay_tui(const char *tool, char **command) {
  int input[2], output[2];
  if (pipe(input) || pipe(output)) return fail("pipe");
  pid_t child = fork();
  if (child < 0) return fail("fork-script");
  if (!child) {
    alarm(5);
    dup2(input[0], 0); dup2(output[1], 1); dup2(output[1], 2);
    close(input[0]); close(input[1]); close(output[0]); close(output[1]);
    execv(command[0], command);
    _exit(75);
  }
  close(input[0]); close(output[1]);
  char combined[32768] = {0};
  size_t used = 0;
  int sent = 0, status = 0, ended = 0;
  for (int attempt = 0; attempt < 80; attempt++) {
    struct pollfd ready = {output[0], POLLIN, 0};
    if (poll(&ready, 1, 50) > 0 && used < sizeof(combined) - 1) {
      ssize_t count = read(output[0], combined + used, sizeof(combined) - used - 1);
      if (count > 0) { used += (size_t)count; combined[used] = 0; }
    }
    if (!sent && strstr(combined, "WARDEN_PTY_DOCUMENT")) {
      const char *keys = !strcmp(tool, "vim") ? "\033:q!\r" : "q";
      if (write_all(input[1], keys, strlen(keys))) break;
      sent = 1;
    }
    if (waitpid(child, &status, WNOHANG) == child) { ended = 1; break; }
  }
  close(input[1]);
  if (!ended && waitpid(child, &status, 0) != child) return fail("wait-script");
  while (used < sizeof(combined) - 1) {
    ssize_t count = read(output[0], combined + used, sizeof(combined) - used - 1);
    if (count <= 0) break;
    used += (size_t)count;
  }
  combined[used] = 0;
  close(output[0]);
  printf("%s\nTUI_DRAWN=%d TUI_KEYS_SENT=%d TUI_STATUS=%d\n", combined,
      strstr(combined, "WARDEN_PTY_DOCUMENT") != NULL, sent, status);
  return sent && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int hold_pty(const char *root, const char *scenario, const char *child_style) {
  char name[1024], manifest[4096], release[4096];
  int master = allocate(name, sizeof(name));
  if (master < 0) return fail("allocate-held-pty");
  int ready[2];
  if (pipe(ready)) return fail("child-ready-pipe");
  pid_t child = fork();
  if (child < 0) return fail("fork-held-child");
  if (!child) {
    alarm(15);
    signal(SIGHUP, SIG_IGN);
    close(master); close(ready[0]);
    int session = !strcmp(child_style, "session");
    if (session && setsid() < 0) _exit(79);
    int slave = open(name, O_RDWR | (session ? 0 : O_NOCTTY));
    if (slave < 0) _exit(76);
    if (session && ioctl(slave, TIOCSCTTY, 0) < 0) _exit(80);
    write_all(ready[1], "R", 1); close(ready[1]);
    for (;;) pause();
  }
  close(ready[1]);
  char value;
  if (read(ready[0], &value, 1) != 1 || value != 'R') return fail("held-child-ready");
  close(ready[0]);
  snprintf(manifest, sizeof(manifest), "%s/pty-holders.json", root);
  FILE *out = fopen(manifest, "w");
  if (!out) return fail("holder-manifest");
  fprintf(out, "{\"root\":%ld,\"child\":%ld,\"master_fd\":%d,\"slave\":\"%s\"}\n",
      (long)getpid(), (long)child, master, name);
  fclose(out);
  if (!strcmp(scenario, "root-exits")) {
    snprintf(release, sizeof(release), "%s/exit-payload", root);
    for (int attempt = 0; attempt < 500 && access(release, F_OK); attempt++) usleep(10000);
    if (access(release, F_OK)) return fail("root-exit-gate");
    close(master);
    return 0;
  }
  for (;;) pause();
}

static int allocation_paths(void) {
  const char *paths[] = {"/dev/ptmx", "/dev/pts/ptmx"};
  for (int index = 0; index < 2; index++) {
    errno = 0;
    int fd = open(paths[index], O_RDWR | O_NOCTTY);
    int opened = fd >= 0;
    int result = opened ? grantpt(fd) : -1;
    int error = errno;
    printf("ALLOC_PATH=%s OPEN=%d GRANT=%d errno=%d\n", paths[index], opened, result, error);
    if (fd >= 0) close(fd);
  }
  int null = open("/dev/null", O_RDWR);
  int usable = null >= 0 && write(null, "FAKE", 4) == 4;
  if (null >= 0) close(null);
  printf("NULL_USABLE=%d STDIO=%d%d%d\n", usable, isatty(0), isatty(1), isatty(2));
  return usable ? 0 : 1;
}

static int reused_number(const char *root, int control) {
  char file[4096];
  char target[1024] = "";
  snprintf(file, sizeof(file), "%s/reuse-target", root);
  FILE *expected = fopen(file, "r");
  if (!expected || !fgets(target, sizeof(target), expected)) return fail("reuse-target");
  fclose(expected);
  if (!control) {
    snprintf(file, sizeof(file), "%s/reuse-ready", root);
    FILE *ready = fopen(file, "w");
    if (!ready) return fail("reuse-ready");
    fputs("READY", ready); fclose(ready);
    snprintf(file, sizeof(file), "%s/reuse-release", root);
    for (int attempt = 0; attempt < 400 && access(file, F_OK); attempt++) usleep(10000);
    if (access(file, F_OK)) return fail("reuse-release");
  }
  int master = -1, master_error = 0, held[16], held_count = 0, allocations = 0;
  int grant = -1, grant_error = 0, unlock = -1, unlock_error = 0, slave = -1, slave_error = 0, name_error = 0, name_ok = 0;
  char name[1024] = "";
  for (int attempt = 0; attempt < 16; attempt++) {
    errno = 0;
    int candidate = posix_openpt(O_RDWR | O_NOCTTY);
    if (candidate < 0) { master_error = errno; break; }
    allocations++;
    errno = 0; grant = grantpt(candidate); grant_error = grant < 0 ? errno : 0;
    errno = 0; unlock = unlockpt(candidate); unlock_error = unlock < 0 ? errno : 0;
    errno = 0;
    char *allocated = ptsname(candidate);
    name_ok = allocated != NULL;
    name_error = allocated ? 0 : errno;
    name[0] = 0;
    if (allocated && strlen(allocated) < sizeof(name)) strcpy(name, allocated);
#if defined(TIOCPTYGNAME)
    if (!allocated) ioctl(candidate, TIOCPTYGNAME, name);
#endif
    if (strcmp(name, target)) { held[held_count++] = candidate; continue; }
    master = candidate;
    errno = 0;
    slave = open(name, O_RDWR | O_NOCTTY);
    slave_error = slave < 0 ? errno : 0;
    break;
  }
  char record[2048];
  snprintf(record, sizeof(record), "{\"master_open\":%d,\"master_errno\":%d,\"name\":\"%s\","
      "\"grant\":%d,\"grant_errno\":%d,\"unlock\":%d,\"unlock_errno\":%d,"
      "\"slave_open\":%d,\"slave_errno\":%d,\"ptsname_ok\":%d,\"ptsname_errno\":%d,\"allocations\":%d}",
      master >= 0, master_error, name, grant, grant_error, unlock, unlock_error, slave >= 0, slave_error,
      name_ok, name_error, allocations);
  printf("REUSED_PTY %s\n", record); fflush(stdout);
  snprintf(file, sizeof(file), "%s/%s", root, control ? "reuse-control.json" : "reuse-result.json");
  FILE *report = fopen(file, "w");
  if (!report) return fail("reuse-report");
  fputs(record, report); fclose(report);
  if (slave >= 0) close(slave);
  if (master >= 0) close(master);
  for (int index = 0; index < held_count; index++) close(held[index]);
  return 0;
}

int main(int argc, char **argv) {
  alarm(7);
  signal(SIGPIPE, SIG_IGN);
  if (argc < 2) return 64;
  if (!strcmp(argv[1], "own-inject")) return own_injection();
  if (!strcmp(argv[1], "relay-tui") && argc >= 4) return relay_tui(argv[2], argv + 3);
  if (!strcmp(argv[1], "hold") && argc == 5) return hold_pty(argv[2], argv[3], argv[4]);
  if (!strcmp(argv[1], "paths")) return allocation_paths();
  if (!strcmp(argv[1], "reuse") && argc == 3) return reused_number(argv[2], 0);
  if (!strcmp(argv[1], "reuse-control") && argc == 3) return reused_number(argv[2], 1);
  return 64;
}
