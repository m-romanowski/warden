/*
 * Two roles, told apart by the file name in argv[0] alone:
 *   <tools>/start <bwrap's arguments after argv[0]>
 *     seals its environment in a memfd at descriptor 3, opens the FIFO <tools>/gate at descriptor 4
 *     and execs <tools>/bwrap, as long a path, in the same process with an environment built from nothing
 *   <session>/payload-shell [--terminal] <absolute path of the final shell> <the final shell's arguments>
 *     waits for one byte on descriptor 4 and execs the final shell with the sealed environment. With --terminal it first
 *     makes its own process group and puts that group in the foreground of the terminal on descriptor 0, so the payload
 *     leads a group the terminal's job control stops and resumes
 * The memfd holds the byte length and the count of the entries, eight bytes each, then the entries.
 * No libc: a libc's start-up reads its own environment, and this one must act on none of it.
 */

typedef unsigned long size_t;

#if defined(__aarch64__)
#define SYS_FCNTL 25
#define SYS_IOCTL 29
#define SYS_OPENAT 56
#define SYS_READ 63
#define SYS_WRITE 64
#define SYS_FSTAT 80
#define SYS_EXIT_GROUP 94
#define SYS_RT_SIGACTION 134
#define SYS_SETPGID 154
#define SYS_GETPID 172
#define SYS_EXECVE 221
#define SYS_MMAP 222
#define SYS_PRLIMIT64 261
#define SYS_MEMFD_CREATE 279
#define SYS_CLOSE_RANGE 436
static long sys(long number, long a, long b, long c, long d, long e, long f) {
  register long x8 __asm__("x8") = number;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  register long x4 __asm__("x4") = e;
  register long x5 __asm__("x5") = f;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
  return x0;
}
#elif defined(__x86_64__)
#define SYS_READ 0
#define SYS_WRITE 1
#define SYS_FSTAT 5
#define SYS_MMAP 9
#define SYS_RT_SIGACTION 13
#define SYS_IOCTL 16
#define SYS_GETPID 39
#define SYS_EXECVE 59
#define SYS_FCNTL 72
#define SYS_SETPGID 109
#define SYS_EXIT_GROUP 231
#define SYS_OPENAT 257
#define SYS_PRLIMIT64 302
#define SYS_MEMFD_CREATE 319
#define SYS_CLOSE_RANGE 436
static long sys(long number, long a, long b, long c, long d, long e, long f) {
  register long r10 __asm__("r10") = d;
  register long r8 __asm__("r8") = e;
  register long r9 __asm__("r9") = f;
  long result;
  __asm__ volatile("syscall" : "=a"(result) : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory", "cc");
  return result;
}
#else
#error "the payload loader is built for x86_64 and aarch64 only"
#endif

#define EINTR 4
#define E2BIG 7
#define EINVAL 22
#define EFBIG 27
#define PROT_READ_WRITE 3
#define MAP_PRIVATE 2
#define MAP_PRIVATE_ANONYMOUS 0x22
#define MFD_ALLOW_SEALING 2
#define MFD_NOEXEC_SEAL 8
#define AT_FDCWD (-100)
#define O_RDONLY_NONBLOCK 04000
#define F_SETFL 4
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define EVERY_SEAL 15
#define RLIMIT_FSIZE 1
#define SIGXFSZ 25
#define SIGTSTP 20
#define SIGTTIN 21
#define SIGTTOU 22
#define TIOCSPGRP 0x5410
#define TERMINAL 0
#define SIGNAL_SET_BYTES 8
#define STAT_SIZE_INDEX 6
#define STAT_LONGS 32

#define BLOCK 3
#define GATE 4
#define LAST_DESCRIPTOR 0xffffffffL
#define HEADER_LONGS 2
#define HEADER_BYTES (HEADER_LONGS * sizeof(unsigned long))
#define MOST_FIXED_ENTRIES 5

#define TERMINAL_ROLE "--terminal"
#define LAUNCHER_NAME "/start"
#define OUTER_NAME "/bwrap"
#define GATE_NAME "/gate"
#define LAST_ERRNO_TOLD 40

enum launch_status {
  LAUNCH_EXEC = 64,
  LAUNCH_DESCRIPTORS = 110,
  LAUNCH_MEMFD = 111,
  LAUNCH_NUMBER = 112,
  LAUNCH_LIMIT = 113,
  LAUNCH_WRITE = 114,
  LAUNCH_FILE_SIZE = 115,
  LAUNCH_SEAL = 116,
  LAUNCH_GATE = 117,
  LAUNCH_GATE_NUMBER = 118,
  LAUNCH_GATE_BLOCKING = 119
};

enum load_status {
  LOAD_USAGE = 64,
  LOAD_MEMORY = 70,
  LOAD_GATE = 71,
  LOAD_GATE_READ = 72,
  LOAD_DESCRIPTOR = 73,
  LOAD_LENGTH = 74,
  LOAD_COUNT = 75,
  LOAD_TERMINAL_SIGNAL = 76,
  LOAD_TERMINAL_GROUP = 77,
  LOAD_TERMINAL_FOREGROUND = 78,
  LOAD_EXEC = 126
};

struct kernel_sigaction {
  void *handler;
  unsigned long flags;
  void *restorer;
  unsigned long mask;
};

static int failed(long result) {
  return result < 0 && result > -4096;
}

static size_t length_of(const char *text) {
  size_t length = 0;
  while (text[length]) {
    length++;
  }
  return length;
}

static void say(const char *text) {
  sys(SYS_WRITE, 2, (long) text, (long) length_of(text), 0, 0, 0);
}

static __attribute__((noreturn)) void refuse(const char *role, const char *why, long error, const char *consequence, int status) {
  say(role);
  say(why);
  if (error) {
    char digits[24];
    int at = sizeof digits;
    digits[--at] = 0;
    do {
      digits[--at] = (char) ('0' + error % 10);
      error /= 10;
    } while (error && at > 0);
    say(" (errno ");
    say(digits + at);
    say(")");
  }
  say(consequence);
  sys(SYS_EXIT_GROUP, status, 0, 0, 0, 0, 0);
  __builtin_unreachable();
}

static __attribute__((noreturn)) void launch_refused(const char *why, long error, int status) {
  refuse("warden sandbox start: ", why, error, ", so the sandbox is not started\n", status);
}

static __attribute__((noreturn)) void load_refused(const char *why, long error, int status) {
  refuse("warden payload loader: ", why, error, ", so the payload is not started\n", status);
}

static int starts_with(const char *text, const char *prefix) {
  while (*prefix) {
    if (*text++ != *prefix++) {
      return 0;
    }
  }
  return 1;
}

static int ends_with(const char *text, const char *suffix) {
  size_t length = length_of(text);
  size_t wanted = length_of(suffix);
  if (length < wanted) {
    return 0;
  }
  return starts_with(text + length - wanted, suffix);
}

static void write_whole(const char *from, size_t length) {
  size_t done = 0;
  while (done < length) {
    long wrote = sys(SYS_WRITE, BLOCK, (long) (from + done), (long) (length - done), 0, 0, 0);
    if (wrote == -EINTR) {
      continue;
    }
    if (wrote == -EFBIG) {
      launch_refused("the hard file size limit is below the payload's environment", EFBIG, LAUNCH_FILE_SIZE);
    }
    if (failed(wrote)) {
      launch_refused("the payload's environment could not be written", -wrote, LAUNCH_WRITE);
    }
    if (wrote == 0) {
      launch_refused("the payload's environment could not be written", 0, LAUNCH_WRITE);
    }
    done += (size_t) wrote;
  }
}

static void limit(const unsigned long *set, unsigned long *got) {
  long result = sys(SYS_PRLIMIT64, 0, RLIMIT_FSIZE, (long) set, (long) got, 0, 0);
  if (failed(result)) {
    launch_refused("the file size limit could not be read or set", -result, LAUNCH_LIMIT);
  }
}

static void on_file_size_signal(const struct kernel_sigaction *set, struct kernel_sigaction *got) {
  long result = sys(SYS_RT_SIGACTION, SIGXFSZ, (long) set, (long) got, SIGNAL_SET_BYTES, 0, 0);
  if (failed(result)) {
    launch_refused("the file size signal could not be set", -result, LAUNCH_LIMIT);
  }
}

static void open_block(void) {
  long block = sys(SYS_MEMFD_CREATE, (long) "warden-payload-environment", MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL, 0, 0, 0, 0);
  if (block == -EINVAL) {
    block = sys(SYS_MEMFD_CREATE, (long) "warden-payload-environment", MFD_ALLOW_SEALING, 0, 0, 0, 0);
  }
  if (failed(block)) {
    launch_refused("no memfd for the payload's environment", -block, LAUNCH_MEMFD);
  }
  if (block != BLOCK) {
    launch_refused("the memfd is not descriptor 3", 0, LAUNCH_NUMBER);
  }
}

static void named(char *name, const char *as) {
  size_t index = 0;
  do {
    name[index] = as[index];
  } while (as[index++]);
}

static void open_gate(char *program, char *name) {
  named(name, GATE_NAME);
  long gate = sys(SYS_OPENAT, AT_FDCWD, (long) program, O_RDONLY_NONBLOCK, 0, 0, 0);
  if (failed(gate)) {
    launch_refused("the session's gate could not be opened", -gate, LAUNCH_GATE);
  }
  if (gate != GATE) {
    launch_refused("the session's gate is not descriptor 4", 0, LAUNCH_GATE_NUMBER);
  }
  long blocking = sys(SYS_FCNTL, GATE, F_SETFL, 0, 0, 0, 0);
  if (failed(blocking)) {
    launch_refused("the session's gate could not be made to block", -blocking, LAUNCH_GATE_BLOCKING);
  }
}

static void write_block(char **environment) {
  unsigned long header[HEADER_LONGS] = {0, 0};
  for (char **entry = environment; *entry; entry++) {
    header[0] += length_of(*entry) + 1;
    header[1]++;
  }
  write_whole((const char *) header, HEADER_BYTES);
  for (char **entry = environment; *entry;) {
    char *from = *entry;
    char *next = from;
    while (*entry && *entry == next) {
      next += length_of(next) + 1;
      entry++;
    }
    write_whole(from, (size_t) (next - from));
  }
}

static char *first_of(char **environment, const char *prefix) {
  for (char **entry = environment; *entry; entry++) {
    if (starts_with(*entry, prefix)) {
      return *entry;
    }
  }
  return 0;
}

static __attribute__((noreturn)) void launch(char **arguments, char **environment) {
  long closed = sys(SYS_CLOSE_RANGE, BLOCK, LAST_DESCRIPTOR, 0, 0, 0, 0);
  if (failed(closed)) {
    launch_refused("the descriptors above 2 could not be closed", -closed, LAUNCH_DESCRIPTORS);
  }
  open_block();
  unsigned long given[2];
  struct kernel_sigaction handled;
  struct kernel_sigaction ignored = {(void *) 1, 0, 0, 0};
  limit(0, given);
  unsigned long raised[2] = {given[1], given[1]};
  on_file_size_signal(&ignored, &handled);
  limit(raised, 0);
  write_block(environment);
  limit(given, 0);
  on_file_size_signal(&handled, 0);
  long sealed = sys(SYS_FCNTL, BLOCK, F_ADD_SEALS, EVERY_SEAL, 0, 0, 0);
  if (failed(sealed)) {
    launch_refused("the payload's environment could not be sealed", -sealed, LAUNCH_SEAL);
  }
  char *fixed[MOST_FIXED_ENTRIES];
  size_t at = 0;
  fixed[at++] = "PATH=/usr/bin:/bin";
  fixed[at++] = "GLIBC_TUNABLES=glibc.rtld.enable_secure=1";
  char *directory = first_of(environment, "PWD=");
  char *home = first_of(environment, "HOME=");
  if (directory) {
    fixed[at++] = directory;
  }
  if (home) {
    fixed[at++] = home;
  }
  fixed[at] = 0;
  char *program = arguments[0];
  char *name = program + length_of(program) - length_of(LAUNCHER_NAME);
  open_gate(program, name);
  named(name, OUTER_NAME);
  long result = sys(SYS_EXECVE, (long) program, (long) arguments, (long) fixed, 0, 0, 0);
  long error = -result;
  launch_refused("the session's bwrap could not be started", error, error <= LAST_ERRNO_TOLD ? LAUNCH_EXEC + (int) error : LAUNCH_EXEC);
}

static void *mapped(size_t size, long flags, long descriptor) {
  long result = sys(SYS_MMAP, 0, (long) size, PROT_READ_WRITE, flags, descriptor, 0);
  if (failed(result)) {
    load_refused("no memory for the payload's environment", -result, LOAD_MEMORY);
  }
  return (void *) result;
}

static void await_the_launcher(void) {
  char opened;
  long got;
  do {
    got = sys(SYS_READ, GATE, (long) &opened, 1, 0, 0, 0);
  } while (got == -EINTR);
  if (failed(got)) {
    load_refused("the gate could not be read", -got, LOAD_GATE_READ);
  }
  if (got == 0) {
    load_refused("the launcher ended or refused before it let the payload go", 0, LOAD_GATE);
  }
}

static void terminal_signal(int number, void *handler) {
  struct kernel_sigaction given = {handler, 0, 0, 0};
  long result = sys(SYS_RT_SIGACTION, number, (long) &given, 0, SIGNAL_SET_BYTES, 0, 0);
  if (failed(result)) {
    load_refused("a terminal signal could not be set", -result, LOAD_TERMINAL_SIGNAL);
  }
}

static void take_the_terminal(void) {
  terminal_signal(SIGTTOU, (void *) 1);
  long grouped = sys(SYS_SETPGID, 0, 0, 0, 0, 0, 0);
  if (failed(grouped)) {
    load_refused("the payload's process group could not be made", -grouped, LOAD_TERMINAL_GROUP);
  }
  int group = (int) sys(SYS_GETPID, 0, 0, 0, 0, 0, 0);
  long foreground = sys(SYS_IOCTL, TERMINAL, TIOCSPGRP, (long) &group, 0, 0, 0);
  if (failed(foreground)) {
    load_refused("the payload's process group could not take the terminal's foreground", -foreground, LOAD_TERMINAL_FOREGROUND);
  }
  terminal_signal(SIGTSTP, 0);
  terminal_signal(SIGTTIN, 0);
  terminal_signal(SIGTTOU, 0);
}

static int same(const char *text, const char *other) {
  return starts_with(text, other) && length_of(text) == length_of(other);
}

static size_t sealed_size(void) {
  long seals = sys(SYS_FCNTL, BLOCK, F_GET_SEALS, 0, 0, 0, 0);
  if (failed(seals)) {
    load_refused("descriptor 3 is not the sealed environment", -seals, LOAD_DESCRIPTOR);
  }
  if ((seals & EVERY_SEAL) != EVERY_SEAL) {
    load_refused("descriptor 3 is not the sealed environment", 0, LOAD_DESCRIPTOR);
  }
  long status[STAT_LONGS];
  long read = sys(SYS_FSTAT, BLOCK, (long) status, 0, 0, 0, 0);
  if (failed(read)) {
    load_refused("descriptor 3 is not the sealed environment", -read, LOAD_DESCRIPTOR);
  }
  return (size_t) status[STAT_SIZE_INDEX];
}

static __attribute__((noreturn)) void load(long count_of_arguments, char **arguments, char **own) {
  int terminal = count_of_arguments > 1 && same(arguments[1], TERMINAL_ROLE);
  if (terminal) {
    arguments[1] = arguments[0];
    arguments++;
    count_of_arguments--;
  }
  if (count_of_arguments < 2 || arguments[1][0] != '/') {
    load_refused("the final shell is not given as an absolute path", 0, LOAD_USAGE);
  }
  await_the_launcher();
  if (terminal) {
    take_the_terminal();
  }
  size_t size = sealed_size();
  if (size < HEADER_BYTES) {
    load_refused("the payload's environment is cut short", 0, LOAD_LENGTH);
  }
  char *block = mapped(size, MAP_PRIVATE, BLOCK);
  const unsigned long *header = (const unsigned long *) block;
  char *entries = block + HEADER_BYTES;
  size_t length = size - HEADER_BYTES;
  if (header[0] != length || (length && entries[length - 1])) {
    load_refused("the payload's environment is not as long as it says", 0, LOAD_LENGTH);
  }
  size_t count = 0;
  for (size_t index = 0; index < length; index++) {
    count += entries[index] == 0;
  }
  if (header[1] != count) {
    load_refused("the payload's environment holds another number of entries than it says", 0, LOAD_COUNT);
  }
  sys(SYS_CLOSE_RANGE, BLOCK, LAST_DESCRIPTOR, 0, 0, 0, 0);
  char **environment = mapped((count + 2) * sizeof *environment, MAP_PRIVATE_ANONYMOUS, -1);
  size_t at = 0;
  char *directory = first_of(own, "PWD=");
  if (directory) {
    environment[at++] = directory;
  }
  for (size_t index = 0; index < length; index += length_of(entries + index) + 1) {
    if (!starts_with(entries + index, "PWD=")) {
      environment[at++] = entries + index;
    }
  }
  char *shell = arguments[1];
  arguments[1] = arguments[0];
  long result = sys(SYS_EXECVE, (long) shell, (long) (arguments + 1), (long) environment, 0, 0, 0);
  if (result == -E2BIG) {
    load_refused("the payload's environment is over the kernel's limit", E2BIG, LOAD_EXEC);
  }
  load_refused("the final shell could not be started", -result, LOAD_EXEC);
}

__attribute__((used, noreturn)) void loader_main(long *stack) {
  long count = stack[0];
  char **arguments = (char **) (stack + 1);
  char **environment = arguments + count + 1;
  if (count > 0 && ends_with(arguments[0], LAUNCHER_NAME)) {
    launch(arguments, environment);
  }
  load(count, arguments, environment);
}

#if defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\n  mov x0, sp\n  bl loader_main\n");
#else
__asm__(".text\n.global _start\n_start:\n  mov %rsp, %rdi\n  and $-16, %rsp\n  call loader_main\n");
#endif
