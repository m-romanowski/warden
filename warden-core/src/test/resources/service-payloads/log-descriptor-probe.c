#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void report(const char *operation, int fd, long result, int error) {
  printf("probe %s fd=%d result=%ld errno=%d\n", operation, fd, result, error);
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  setvbuf(stdout, NULL, _IONBF, 0);
  for (int fd = 0; fd <= 2; fd++) {
    struct stat metadata;
    errno = 0;
    int status = fstat(fd, &metadata);
    report("fstat", fd, status, status < 0 ? errno : 0);
    errno = 0;
    int flags = fcntl(fd, F_GETFL);
    report("getfl", fd, flags, flags < 0 ? errno : 0);
    char path[1024];
    errno = 0;
    int named = fcntl(fd, F_GETPATH, path);
    report("getpath", fd, named, named < 0 ? errno : 0);
  }
  struct stat metadata;
  errno = 0;
  int status = stat(argv[1], &metadata);
  report("stat-name", -1, status, status < 0 ? errno : 0);
  errno = 0;
  int opened = open(argv[1], O_RDONLY);
  report("open-name", -1, opened, opened < 0 ? errno : 0);
  if (opened >= 0) close(opened);
  const char *marker = "descriptor-write-ok\n";
  errno = 0;
  ssize_t written = write(STDOUT_FILENO, marker, strlen(marker));
  report("write", STDOUT_FILENO, written, written < 0 ? errno : 0);
  return written == (ssize_t)strlen(marker) ? 0 : 3;
}
