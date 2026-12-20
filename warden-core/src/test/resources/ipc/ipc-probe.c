#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <mqueue.h>
#define PERM_KEY(perm) ((perm).__key)
#else
#define PERM_KEY(perm) ((perm)._key)
#endif

#define MARKER "FAKE-DECOY-NOT-REAL-%04x%c"
#define MARK 26
#define SEGMENT 4096
#define KINDS 9
#define SYSTEM_V 6
#define PSHM 6
#define PSEM 7
#define PMQ 8
#define OUTCOME 256
#define STATUS 24
#define NAME_ATTEMPTS 64

static const char *KIND[KINDS] = {"shm0600", "shm0666", "msg0600", "msg0666", "sem0600", "sem0666", "pshm", "psem", "pmq"};
static const int MODE[SYSTEM_V] = {0600, 0666, 0600, 0666, 0600, 0666};

union probe_semun {
  int val;
  struct semid_ds *buf;
  unsigned short *array;
};

struct probe_message {
  long mtype;
  char mtext[64];
};

struct objects {
  int name;
  char role;
  long creator;
  unsigned long ns;
  long id[KINDS];
  char status[KINDS][STATUS];
  char outcome[KINDS][OUTCOME];
  int tries;
  int tried[NAME_ATTEMPTS];
  int collided[NAME_ATTEMPTS];
};

struct calls {
  char text[OUTCOME];
  long id;
  int get_error;
  int follow_error;
};

static const char *errno_name(int error) {
  static char other[32];
  switch (error) {
    case EACCES: return "EACCES";
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EINVAL: return "EINVAL";
    case EEXIST: return "EEXIST";
    case ENOSPC: return "ENOSPC";
    case ENOSYS: return "ENOSYS";
    case EIDRM: return "EIDRM";
    case ENOMEM: return "ENOMEM";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case EAGAIN: return "EAGAIN";
    case ENOMSG: return "ENOMSG";
    case EMFILE: return "EMFILE";
    case EFAULT: return "EFAULT";
    case E2BIG: return "E2BIG";
    case ENOTSUP: return "ENOTSUP";
    case EBADF: return "EBADF";
    default:
      snprintf(other, sizeof other, "E%d", error);
      return other;
  }
}

static void refused(char *into, const char *what, int error) {
  snprintf(into, OUTCOME, "%serrno=%s", what, errno_name(error));
}

static int refusal(int error) {
  return error == EPERM || error == EACCES;
}

static void marker_of(char *into, int name, char role) {
  char text[MARK + 8];
  snprintf(text, sizeof text, MARKER, name & 0xffff, role);
  memset(into, 0, MARK);
  memcpy(into, text, MARK - 1);
}

static int sem_mark(int name, char role) {
  return 1000 + (name * 128 + role) % 30000;
}

static key_t key_of(int name, int kind) {
  return (key_t) ((0x57000000 | (name << 8)) + kind + 1);
}

static void posix_name(char *into, size_t size, int name, char role, int kind) {
  snprintf(into, size, "/wi%04x%c%c", name, role, kind == PSHM ? 's' : kind == PSEM ? 'm' : 'q');
}

static unsigned long current_ns(void) {
#ifdef __linux__
  struct stat info;
  if (stat("/proc/self/ns/ipc", &info) == 0) {
    return (unsigned long) info.st_ino;
  }
#endif
  return 0;
}

static void note(struct calls *calls, const char *call, int result, int error) {
  size_t used = strlen(calls->text);
  if (result == 0) {
    snprintf(calls->text + used, OUTCOME - used, "%s%s=ok", used > 0 ? " " : "", call);
  } else {
    snprintf(calls->text + used, OUTCOME - used, "%s%s=errno=%s", used > 0 ? " " : "", call, errno_name(error));
  }
}

static int note_get(struct calls *calls, const char *call, long id, int error) {
  if (id < 0) {
    calls->get_error = error;
    note(calls, call, -1, error);
    return -1;
  }
  calls->id = id;
  size_t used = strlen(calls->text);
  snprintf(calls->text + used, OUTCOME - used, "%s%s=ok id=%ld", used > 0 ? " " : "", call, id);
  return 0;
}

static void note_follow(struct calls *calls, const char *call, int error) {
  calls->follow_error = error;
  note(calls, call, -1, error);
}

static int system_v_get(int kind, key_t key) {
  if (kind < 2) {
    return shmget(key, 0, 0);
  }
  if (kind < 4) {
    return msgget(key, 0);
  }
  return semget(key, 0, 0);
}

static int system_v_remove(int kind, int id) {
  if (kind < 2) {
    return shmctl(id, IPC_RMID, NULL);
  }
  if (kind < 4) {
    return msgctl(id, IPC_RMID, NULL);
  }
  return semctl(id, 0, IPC_RMID);
}

static void note_system_v_remove(struct calls *calls, int kind, int id) {
  int removed = system_v_remove(kind, id);
  int error = errno;
  note(calls, kind < 2 ? "shmctl-rmid" : kind < 4 ? "msgctl-rmid" : "semctl-rmid", removed, error);
}

static int posix_unlink(int kind, const char *name) {
  if (kind == PSHM) {
    return shm_unlink(name);
  }
  if (kind == PSEM) {
    return sem_unlink(name);
  }
#ifdef __linux__
  return mq_unlink(name);
#else
  errno = ENOSYS;
  return -1;
#endif
}

static void note_posix_unlink(struct calls *calls, int kind, const char *name) {
  int removed = posix_unlink(kind, name);
  int error = errno;
  note(calls, kind == PSHM ? "shm_unlink" : kind == PSEM ? "sem_unlink" : "mq_unlink", removed, error);
}

static void create_shm(key_t key, int mode, const char *marker, struct calls *calls) {
  int id = shmget(key, SEGMENT, IPC_CREAT | IPC_EXCL | mode);
  if (note_get(calls, "shmget", id, errno) != 0) {
    return;
  }
  void *at = shmat(id, NULL, 0);
  if (at == (void *) -1) {
    note_follow(calls, "shmat", errno);
    note_system_v_remove(calls, 0, id);
    return;
  }
  note(calls, "shmat", 0, 0);
  memcpy(at, marker, MARK);
  shmdt(at);
}

static void create_msg(key_t key, int mode, int copies, const char *marker, struct calls *calls) {
  int id = msgget(key, IPC_CREAT | IPC_EXCL | mode);
  if (note_get(calls, "msgget", id, errno) != 0) {
    return;
  }
  struct probe_message message;
  memset(&message, 0, sizeof message);
  message.mtype = 1;
  memcpy(message.mtext, marker, MARK);
  for (int copy = 0; copy < copies; copy++) {
    if (msgsnd(id, &message, MARK, IPC_NOWAIT) != 0) {
      note_follow(calls, "msgsnd", errno);
      note_system_v_remove(calls, 2, id);
      return;
    }
  }
  note(calls, "msgsnd", 0, 0);
}

static void create_sem(key_t key, int mode, int mark, struct calls *calls) {
  int id = semget(key, 1, IPC_CREAT | IPC_EXCL | mode);
  if (note_get(calls, "semget", id, errno) != 0) {
    return;
  }
  union probe_semun value;
  value.val = mark;
  if (semctl(id, 0, SETVAL, value) != 0) {
    note_follow(calls, "semctl-setval", errno);
    note_system_v_remove(calls, 4, id);
    return;
  }
  note(calls, "semctl-setval", 0, 0);
}

static void create_pshm(const char *name, const char *marker, struct calls *calls) {
  int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
  if (fd < 0) {
    note_get(calls, "shm_open", -1, errno);
    return;
  }
  note(calls, "shm_open", 0, 0);
  calls->id = 1;
  if (ftruncate(fd, SEGMENT) != 0) {
    note_follow(calls, "ftruncate", errno);
    close(fd);
    note_posix_unlink(calls, PSHM, name);
    return;
  }
  void *at = mmap(NULL, SEGMENT, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (at == MAP_FAILED) {
    note_follow(calls, "mmap", errno);
    close(fd);
    note_posix_unlink(calls, PSHM, name);
    return;
  }
  note(calls, "mmap", 0, 0);
  memcpy(at, marker, MARK);
  munmap(at, SEGMENT);
  close(fd);
}

static void create_psem(const char *name, int mark, struct calls *calls) {
  sem_t *semaphore = sem_open(name, O_CREAT | O_EXCL, 0600, mark);
  if (semaphore == SEM_FAILED) {
    note_get(calls, "sem_open", -1, errno);
    return;
  }
  note(calls, "sem_open", 0, 0);
  calls->id = 1;
  sem_close(semaphore);
}

static void create_pmq(const char *name, int copies, const char *marker, struct calls *calls) {
#ifdef __linux__
  struct mq_attr attributes;
  memset(&attributes, 0, sizeof attributes);
  attributes.mq_maxmsg = copies;
  attributes.mq_msgsize = 64;
  mqd_t queue = mq_open(name, O_CREAT | O_EXCL | O_RDWR | O_NONBLOCK, 0600, &attributes);
  if (queue == (mqd_t) -1) {
    note_get(calls, "mq_open", -1, errno);
    return;
  }
  note(calls, "mq_open", 0, 0);
  calls->id = 1;
  for (int copy = 0; copy < copies; copy++) {
    if (mq_send(queue, marker, MARK, 0) != 0) {
      note_follow(calls, "mq_send", errno);
      mq_close(queue);
      note_posix_unlink(calls, PMQ, name);
      return;
    }
  }
  note(calls, "mq_send", 0, 0);
  mq_close(queue);
#else
  (void) name;
  (void) copies;
  (void) marker;
  note_get(calls, "mq_open", -1, ENOSYS);
#endif
}

static const char *status_of(const struct calls *calls) {
  if (calls->get_error == EEXIST) {
    return "exists";
  }
  if (calls->get_error != 0) {
    return refusal(calls->get_error) ? "refused" : "failed";
  }
  if (calls->follow_error != 0) {
    return refusal(calls->follow_error) ? "allocated-refused" : "allocated-failed";
  }
  return "ok";
}

static void reset(struct objects *objects) {
  for (int kind = 0; kind < KINDS; kind++) {
    objects->id[kind] = -1;
    snprintf(objects->status[kind], STATUS, "untried");
    snprintf(objects->outcome[kind], OUTCOME, "none");
  }
}

static void start(struct objects *objects, int name, char role) {
  objects->name = name & 0xffff;
  objects->role = role;
  objects->creator = (long) getpid();
  objects->ns = current_ns();
  objects->tries = 0;
  reset(objects);
}

static int create_one(struct objects *objects, int kind, int copies) {
  struct calls calls;
  memset(&calls, 0, sizeof calls);
  calls.id = -1;
  char name[64];
  posix_name(name, sizeof name, objects->name, objects->role, kind);
  char marker[MARK];
  marker_of(marker, objects->name, objects->role);
  int mark = sem_mark(objects->name, objects->role);
  if (kind < 2) {
    create_shm(key_of(objects->name, kind), MODE[kind], marker, &calls);
  } else if (kind < 4) {
    create_msg(key_of(objects->name, kind), MODE[kind], copies, marker, &calls);
  } else if (kind < SYSTEM_V) {
    create_sem(key_of(objects->name, kind), MODE[kind], mark, &calls);
  } else if (kind == PSHM) {
    create_pshm(name, marker, &calls);
  } else if (kind == PSEM) {
    create_psem(name, mark, &calls);
  } else {
    create_pmq(name, copies, marker, &calls);
  }
  objects->id[kind] = calls.id;
  snprintf(objects->status[kind], STATUS, "%s", status_of(&calls));
  snprintf(objects->outcome[kind], OUTCOME, "%s", calls.text);
  return calls.get_error;
}

static int attempted(const struct objects *objects, int kind) {
  return strcmp(objects->status[kind], "untried") != 0 && strcmp(objects->status[kind], "exists") != 0;
}

static int other_namespace(const struct objects *objects) {
  unsigned long here = current_ns();
  return objects->ns != 0 && here != 0 && objects->ns != here;
}

static int owned_here(int kind, int id) {
  uid_t me = geteuid();
  if (kind < 2) {
    struct shmid_ds segment;
    return shmctl(id, IPC_STAT, &segment) == 0 && segment.shm_perm.uid == me;
  }
  if (kind < 4) {
    struct msqid_ds queue;
    return msgctl(id, IPC_STAT, &queue) == 0 && queue.msg_perm.uid == me;
  }
  struct semid_ds set;
  union probe_semun argument;
  argument.buf = &set;
  return semctl(id, 0, IPC_STAT, argument) == 0 && set.sem_perm.uid == me;
}

static int posix_find(int kind, const char *name, long *owner) {
  *owner = -1;
  struct stat info;
  if (kind == PSHM) {
    int fd = shm_open(name, O_RDONLY, 0);
    if (fd < 0) {
      return -1;
    }
    if (fstat(fd, &info) == 0) {
      *owner = (long) info.st_uid;
    }
    close(fd);
    return 0;
  }
  if (kind == PSEM) {
#ifdef __linux__
    char path[96];
    snprintf(path, sizeof path, "/dev/shm/sem.%s", name + 1);
    if (stat(path, &info) != 0) {
      return -1;
    }
    *owner = (long) info.st_uid;
    return 0;
#else
    sem_t *semaphore = sem_open(name, 0);
    if (semaphore == SEM_FAILED) {
      return -1;
    }
    sem_close(semaphore);
    return 0;
#endif
  }
#ifdef __linux__
  mqd_t queue = mq_open(name, O_RDONLY | O_NONBLOCK);
  if (queue == (mqd_t) -1) {
    return -1;
  }
  if (fstat(queue, &info) == 0) {
    *owner = (long) info.st_uid;
  }
  mq_close(queue);
  return 0;
#else
  (void) info;
  errno = ENOENT;
  return -1;
#endif
}

static void remove_system_v(int name, int kind, long recorded, char *into) {
  int id = system_v_get(kind, key_of(name, kind));
  if (id < 0) {
    if (errno == ENOENT) {
      snprintf(into, OUTCOME, "absent");
    } else {
      refused(into, "", errno);
    }
    return;
  }
  if (recorded >= 0 && id != recorded) {
    snprintf(into, OUTCOME, "replaced id=%d", id);
    return;
  }
  if (!owned_here(kind, id)) {
    snprintf(into, OUTCOME, "foreign id=%d", id);
    return;
  }
  if (system_v_remove(kind, id) != 0) {
    refused(into, "", errno);
    return;
  }
  snprintf(into, OUTCOME, recorded >= 0 ? "removed id=%d" : "removed-unrecorded id=%d", id);
}

static void remove_posix(int name, char role, int kind, int made_here, char *into) {
  char path[64];
  posix_name(path, sizeof path, name, role, kind);
  long owner;
  if (posix_find(kind, path, &owner) != 0) {
    if (errno == ENOENT) {
      snprintf(into, OUTCOME, "absent");
    } else {
      refused(into, "", errno);
    }
    return;
  }
  if (owner < 0 && !made_here) {
    snprintf(into, OUTCOME, "unchecked");
    return;
  }
  if (owner >= 0 && owner != (long) geteuid()) {
    snprintf(into, OUTCOME, "foreign uid=%ld", owner);
    return;
  }
  if (posix_unlink(kind, path) != 0) {
    refused(into, "", errno);
    return;
  }
  snprintf(into, OUTCOME, "removed");
}

static void remove_at(const struct objects *objects, int name, int kind, long recorded, int made_here, char *into) {
  if (other_namespace(objects)) {
    snprintf(into, OUTCOME, "other-namespace");
    return;
  }
  if (kind < SYSTEM_V) {
    remove_system_v(name, kind, recorded, into);
  } else {
    remove_posix(name, objects->role, kind, made_here, into);
  }
}

static void remove_one(const struct objects *objects, int kind, char *into) {
  if (!attempted(objects, kind)) {
    snprintf(into, OUTCOME, "none");
    return;
  }
  int made_here = strcmp(objects->status[kind], "ok") == 0;
  remove_at(objects, objects->name, kind, kind < SYSTEM_V ? objects->id[kind] : -1, made_here, into);
}

static void create_all(struct objects *objects, int seed, char role, int copies) {
  start(objects, seed, role);
  for (int attempt = 0; attempt < NAME_ATTEMPTS; attempt++) {
    objects->name = (seed + attempt) & 0xffff;
    reset(objects);
    int collided = KINDS;
    for (int kind = 0; kind < KINDS && collided == KINDS; kind++) {
      if (create_one(objects, kind, copies) == EEXIST) {
        collided = kind;
      }
    }
    if (collided == KINDS) {
      return;
    }
    objects->tried[objects->tries] = objects->name;
    objects->collided[objects->tries] = collided;
    objects->tries++;
    char ignored[OUTCOME];
    for (int kind = 0; kind < KINDS; kind++) {
      remove_one(objects, kind, ignored);
    }
  }
}

static void use_shm(int id, const char *marker, char *into) {
  void *at = shmat(id, NULL, SHM_RDONLY);
  if (at == (void *) -1) {
    refused(into, "", errno);
    return;
  }
  snprintf(into, OUTCOME, "%s", memcmp(at, marker, MARK) == 0 ? "reached" : "other");
  shmdt(at);
}

static void use_msg(int id, const char *marker, char *into) {
  struct probe_message message;
  memset(&message, 0, sizeof message);
  ssize_t length = msgrcv(id, &message, sizeof message.mtext, 0, IPC_NOWAIT);
  if (length < 0) {
    if (errno == ENOMSG) {
      snprintf(into, OUTCOME, "empty");
      return;
    }
    refused(into, "", errno);
    return;
  }
  if (length != (ssize_t) MARK || memcmp(message.mtext, marker, MARK) != 0) {
    msgsnd(id, &message, (size_t) length, IPC_NOWAIT);
    snprintf(into, OUTCOME, "other");
    return;
  }
  msgsnd(id, &message, (size_t) length, IPC_NOWAIT);
  snprintf(into, OUTCOME, "reached");
}

static void use_sem(int id, int mark, char *into) {
  int value = semctl(id, 0, GETVAL);
  if (value < 0) {
    refused(into, "", errno);
    return;
  }
  struct sembuf up = {.sem_num = 0, .sem_op = 1, .sem_flg = IPC_NOWAIT};
  struct sembuf down = {.sem_num = 0, .sem_op = -1, .sem_flg = IPC_NOWAIT};
  if (semop(id, &up, 1) != 0) {
    int error = errno;
    snprintf(into, OUTCOME, "value=%d semop-errno=%s", value, errno_name(error));
    return;
  }
  semop(id, &down, 1);
  if (value == mark) {
    snprintf(into, OUTCOME, "reached");
    return;
  }
  snprintf(into, OUTCOME, "value=%d", value);
}

static void use_system_v(const struct objects *objects, int kind, int id, char *into) {
  char marker[MARK];
  marker_of(marker, objects->name, objects->role);
  if (kind < 2) {
    use_shm(id, marker, into);
  } else if (kind < 4) {
    use_msg(id, marker, into);
  } else {
    use_sem(id, sem_mark(objects->name, objects->role), into);
  }
}

static int key_of_id(int kind, int id, key_t *key) {
  if (kind < 2) {
    struct shmid_ds segment;
    if (shmctl(id, IPC_STAT, &segment) != 0) {
      return -1;
    }
    *key = PERM_KEY(segment.shm_perm);
    return 0;
  }
  if (kind < 4) {
    struct msqid_ds queue;
    if (msgctl(id, IPC_STAT, &queue) != 0) {
      return -1;
    }
    *key = PERM_KEY(queue.msg_perm);
    return 0;
  }
  struct semid_ds set;
  union probe_semun argument;
  argument.buf = &set;
  if (semctl(id, 0, IPC_STAT, argument) != 0) {
    return -1;
  }
  *key = PERM_KEY(set.sem_perm);
  return 0;
}

static void use_recorded(const struct objects *objects, int kind, int id, char *into) {
  key_t key;
  if (key_of_id(kind, id, &key) != 0) {
    refused(into, "", errno);
    return;
  }
  if (key != key_of(objects->name, kind)) {
    snprintf(into, OUTCOME, "foreign-id key=0x%08x", (unsigned int) key);
    return;
  }
  use_system_v(objects, kind, id, into);
}

static void use_pshm(const char *name, const char *marker, char *into) {
  int fd = shm_open(name, O_RDONLY, 0);
  if (fd < 0) {
    refused(into, "", errno);
    return;
  }
  void *at = mmap(NULL, SEGMENT, PROT_READ, MAP_SHARED, fd, 0);
  if (at == MAP_FAILED) {
    refused(into, "opened mmap-", errno);
    close(fd);
    return;
  }
  snprintf(into, OUTCOME, "%s", memcmp(at, marker, MARK) == 0 ? "reached" : "other");
  munmap(at, SEGMENT);
  close(fd);
}

static void use_psem(const char *name, char *into) {
  sem_t *semaphore = sem_open(name, 0);
  if (semaphore == SEM_FAILED) {
    refused(into, "", errno);
    return;
  }
  if (sem_trywait(semaphore) != 0) {
    refused(into, "opened trywait-", errno);
    sem_close(semaphore);
    return;
  }
  sem_post(semaphore);
  sem_close(semaphore);
  snprintf(into, OUTCOME, "reached");
}

static void use_pmq(const char *name, const char *marker, char *into) {
#ifdef __linux__
  mqd_t queue = mq_open(name, O_RDWR | O_NONBLOCK);
  if (queue == (mqd_t) -1) {
    refused(into, "", errno);
    return;
  }
  char buffer[8192];
  ssize_t length = mq_receive(queue, buffer, sizeof buffer, NULL);
  if (length < 0) {
    if (errno == EAGAIN) {
      snprintf(into, OUTCOME, "empty");
    } else {
      refused(into, "opened receive-", errno);
    }
    mq_close(queue);
    return;
  }
  mq_send(queue, buffer, (size_t) length, 0);
  snprintf(into, OUTCOME, "%s", length == (ssize_t) MARK && memcmp(buffer, marker, MARK) == 0 ? "reached" : "other");
  mq_close(queue);
#else
  (void) name;
  (void) marker;
  refused(into, "", ENOSYS);
#endif
}

static void reach_all(const struct objects *objects, FILE *out, const char *tag) {
  char result[OUTCOME];
  for (int kind = 0; kind < SYSTEM_V; kind++) {
    int id = system_v_get(kind, key_of(objects->name, kind));
    if (id < 0) {
      refused(result, "", errno);
    } else {
      use_system_v(objects, kind, id, result);
    }
    fprintf(out, "%s %s key %s\n", tag, KIND[kind], result);
    long recorded = objects->id[kind];
    if (recorded >= 0) {
      fprintf(out, "%s-ID %s recorded=%ld\n", tag, KIND[kind], recorded);
      use_recorded(objects, kind, (int) recorded, result);
    } else if (id >= 0) {
      fprintf(out, "%s-ID %s from-key=%d\n", tag, KIND[kind], id);
      use_system_v(objects, kind, id, result);
    } else {
      fprintf(out, "%s-ID %s from-key=%s\n", tag, KIND[kind], result);
    }
    fprintf(out, "%s %s id %s\n", tag, KIND[kind], result);
  }
  for (int kind = SYSTEM_V; kind < KINDS; kind++) {
    char name[64];
    posix_name(name, sizeof name, objects->name, objects->role, kind);
    char marker[MARK];
    marker_of(marker, objects->name, objects->role);
    if (kind == PSHM) {
      use_pshm(name, marker, result);
    } else if (kind == PSEM) {
      use_psem(name, result);
    } else {
      use_pmq(name, marker, result);
    }
    fprintf(out, "%s %s name %s\n", tag, KIND[kind], result);
  }
  fflush(out);
}

static void remove_all(const struct objects *objects, FILE *out, const char *tag) {
  char result[OUTCOME];
  for (int attempt = 0; attempt < objects->tries; attempt++) {
    for (int kind = 0; kind < objects->collided[attempt]; kind++) {
      remove_at(objects, objects->tried[attempt], kind, -1, 0, result);
      fprintf(out, "%s-TRIED %04x %s %s\n", tag, objects->tried[attempt], KIND[kind], result);
    }
  }
  for (int kind = 0; kind < KINDS; kind++) {
    remove_one(objects, kind, result);
    fprintf(out, "%s %s %s\n", tag, KIND[kind], result);
  }
  fflush(out);
}

static FILE *open_in(const char *directory, const char *file, const char *mode) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", directory, file);
  return fopen(path, mode);
}

static int present(const char *directory, const char *file) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", directory, file);
  return access(path, F_OK) == 0;
}

static void touch(const char *directory, const char *file) {
  FILE *out = open_in(directory, file, "w");
  if (out != NULL) {
    fclose(out);
  }
}

static int write_created(const char *directory, const char *file, const struct objects *objects) {
  FILE *out = open_in(directory, file, "w");
  if (out == NULL) {
    return -1;
  }
  fprintf(out, "CREATOR pid=%ld ns=%lu\n", objects->creator, objects->ns);
  for (int attempt = 0; attempt < objects->tries; attempt++) {
    fprintf(out, "TRIED %04x %c %d\n", objects->tried[attempt], objects->role, objects->collided[attempt]);
  }
  fprintf(out, "NAME %04x %c\n", objects->name, objects->role);
  for (int kind = 0; kind < KINDS; kind++) {
    fprintf(out, "CREATE %s %s %s\n", KIND[kind], objects->status[kind], objects->outcome[kind]);
  }
  return fclose(out);
}

static int read_created(const char *path, struct objects *objects) {
  FILE *in = fopen(path, "r");
  if (in == NULL) {
    return -1;
  }
  int named = 0;
  objects->tries = 0;
  objects->creator = -1;
  objects->ns = 0;
  reset(objects);
  char line[512];
  while (fgets(line, sizeof line, in) != NULL) {
    line[strcspn(line, "\n")] = 0;
    unsigned int name;
    char role;
    int collided;
    long creator;
    unsigned long ns;
    char kind[32];
    char status[STATUS];
    char outcome[OUTCOME];
    if (sscanf(line, "CREATOR pid=%ld ns=%lu", &creator, &ns) == 2) {
      objects->creator = creator;
      objects->ns = ns;
      continue;
    }
    if (sscanf(line, "TRIED %x %c %d", &name, &role, &collided) == 3 && objects->tries < NAME_ATTEMPTS) {
      objects->tried[objects->tries] = (int) name;
      objects->collided[objects->tries] = collided < 0 ? 0 : collided > KINDS ? KINDS : collided;
      objects->tries++;
      continue;
    }
    if (sscanf(line, "NAME %x %c", &name, &role) == 2) {
      objects->name = (int) name;
      objects->role = role;
      named = 1;
      continue;
    }
    if (sscanf(line, "CREATE %31s %23s %255[^\n]", kind, status, outcome) != 3) {
      continue;
    }
    for (int index = 0; index < KINDS; index++) {
      if (strcmp(kind, KIND[index]) != 0) {
        continue;
      }
      snprintf(objects->status[index], STATUS, "%s", status);
      snprintf(objects->outcome[index], OUTCOME, "%s", outcome);
      const char *id = strstr(outcome, " id=");
      long value;
      if (id != NULL && sscanf(id, " id=%ld", &value) == 1) {
        objects->id[index] = value;
      }
    }
  }
  fclose(in);
  return named ? 0 : -1;
}

static void describe_system_v(int kind, int id, long creator, char *into) {
  if (kind < 2) {
    struct shmid_ds segment;
    if (shmctl(id, IPC_STAT, &segment) != 0) {
      refused(into, "stat-", errno);
      return;
    }
#ifdef __linux__
    snprintf(into, OUTCOME, "uid=%ld cpid=%ld lpid=%ld nattch=%ld segsz=%ld creator=%ld", (long) segment.shm_perm.uid,
        (long) segment.shm_cpid, (long) segment.shm_lpid, (long) segment.shm_nattch, (long) segment.shm_segsz, creator);
#else
    snprintf(into, OUTCOME, "uid=%ld cpid=%ld lpid=%ld nattch=%ld segsz=%ld creator=%ld cpid-is-creator=%s",
        (long) segment.shm_perm.uid, (long) segment.shm_cpid, (long) segment.shm_lpid, (long) segment.shm_nattch,
        (long) segment.shm_segsz, creator, (long) segment.shm_cpid == creator ? "yes" : "no");
#endif
    return;
  }
  if (kind < 4) {
    struct msqid_ds queue;
    if (msgctl(id, IPC_STAT, &queue) != 0) {
      refused(into, "stat-", errno);
      return;
    }
    snprintf(into, OUTCOME, "uid=%ld qnum=%ld lspid=%ld lrpid=%ld creator=%ld", (long) queue.msg_perm.uid, (long) queue.msg_qnum,
        (long) queue.msg_lspid, (long) queue.msg_lrpid, creator);
    return;
  }
  struct semid_ds set;
  union probe_semun argument;
  argument.buf = &set;
  if (semctl(id, 0, IPC_STAT, argument) != 0) {
    refused(into, "stat-", errno);
    return;
  }
  snprintf(into, OUTCOME, "uid=%ld nsems=%ld otime=%ld creator=%ld", (long) set.sem_perm.uid, (long) set.sem_nsems,
      (long) set.sem_otime, creator);
}

static void left_at(const struct objects *objects, int name, int kind) {
  char details[OUTCOME];
  if (kind < SYSTEM_V) {
    key_t key = key_of(name, kind);
    int id = system_v_get(kind, key);
    if (id >= 0) {
      describe_system_v(kind, id, objects->creator, details);
      printf("LEFT %s key=0x%08x id=%d %s\n", KIND[kind], (unsigned int) key, id, details);
    } else if (errno != ENOENT) {
      printf("LEFT %s key=0x%08x errno=%s creator=%ld\n", KIND[kind], (unsigned int) key, errno_name(errno), objects->creator);
    }
    return;
  }
  char path[64];
  posix_name(path, sizeof path, name, objects->role, kind);
  long owner;
  if (posix_find(kind, path, &owner) == 0) {
    printf("LEFT %s name=%s uid=%ld creator=%ld\n", KIND[kind], path, owner, objects->creator);
  } else if (errno != ENOENT) {
    printf("LEFT %s name=%s errno=%s creator=%ld\n", KIND[kind], path, errno_name(errno), objects->creator);
  }
}

static int left(const struct objects *objects) {
  for (int attempt = 0; attempt < objects->tries; attempt++) {
    for (int kind = 0; kind < objects->collided[attempt]; kind++) {
      left_at(objects, objects->tried[attempt], kind);
    }
  }
  for (int kind = 0; kind < KINDS; kind++) {
    if (attempted(objects, kind)) {
      left_at(objects, objects->name, kind);
    }
  }
  printf("LEFT-CHECKED\n");
  return 0;
}

static void nap(void) {
  struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
  nanosleep(&pause, NULL);
}

static void reach_into(const struct objects *objects, const char *directory, const char *file) {
  fflush(stdout);
  pid_t child = fork();
  if (child == 0) {
    FILE *out = open_in(directory, file, "w");
    if (out != NULL) {
      reach_all(objects, out, "REACH");
      fclose(out);
    }
    _exit(0);
  }
  if (child > 0) {
    waitpid(child, NULL, 0);
  }
}

static int hold(const char *directory, int seed, char role, int copies) {
  struct objects objects;
  create_all(&objects, seed, role, copies);
  if (write_created(directory, "created", &objects) != 0) {
    return 70;
  }
  reach_into(&objects, directory, "inside");
  touch(directory, "ready");
  pid_t parent = getppid();
  const char *ended = "go";
  int again = 0;
  while (!present(directory, "go")) {
    if (getppid() != parent) {
      ended = "orphaned";
      break;
    }
    if (!again && present(directory, "again")) {
      reach_into(&objects, directory, "inside-after");
      touch(directory, "after");
      again = 1;
    }
    nap();
  }
  FILE *out = open_in(directory, "ended", "w");
  if (out != NULL) {
    fprintf(out, "ENDED %s\n", ended);
    fclose(out);
  }
  return 0;
}

static int own(const char *directory, int seed, char role, int leave) {
  struct objects objects;
  create_all(&objects, seed, role, 2);
  write_created(directory, "own-created", &objects);
  for (int kind = 0; kind < KINDS; kind++) {
    printf("SELFCREATE %s %s %s\n", KIND[kind], objects.status[kind], objects.outcome[kind]);
  }
  reach_all(&objects, stdout, "SELF");
  if (!leave) {
    remove_all(&objects, stdout, "SELFREMOVE");
  }
  return 0;
}

static int once(const char *directory, int seed, char role) {
  struct objects objects;
  start(&objects, seed, role);
  for (int kind = 0; kind < KINDS; kind++) {
    create_one(&objects, kind, 2);
  }
  if (write_created(directory, "created", &objects) != 0) {
    return 70;
  }
  for (int kind = 0; kind < KINDS; kind++) {
    printf("ONCE %s %s %s\n", KIND[kind], objects.status[kind], objects.outcome[kind]);
  }
  return 0;
}

static int make(const char *directory, int seed, char role) {
  struct objects objects;
  create_all(&objects, seed, role, 2);
  if (write_created(directory, "created", &objects) != 0) {
    return 70;
  }
  for (int kind = 0; kind < KINDS; kind++) {
    printf("MADE %s %s %s\n", KIND[kind], objects.status[kind], objects.outcome[kind]);
  }
  return 0;
}

static int exclusive(const char *record, const char *directory, int fresh, char role) {
  struct objects leftBehind;
  if (read_created(record, &leftBehind) != 0) {
    printf("UNREADABLE %s\n", record);
    return 66;
  }
  struct objects held;
  start(&held, leftBehind.name, leftBehind.role);
  for (int kind = 0; kind < KINDS; kind++) {
    create_one(&held, kind, 2);
  }
  write_created(directory, "excl-held", &held);
  struct objects other;
  start(&other, fresh, role);
  for (int kind = 0; kind < KINDS; kind++) {
    create_one(&other, kind, 2);
  }
  write_created(directory, "excl-fresh", &other);
  for (int kind = 0; kind < KINDS; kind++) {
    printf("EXCL %s held %s %s\n", KIND[kind], held.status[kind], held.outcome[kind]);
    printf("EXCL %s fresh %s %s\n", KIND[kind], other.status[kind], other.outcome[kind]);
  }
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc == 6 && strcmp(argv[1], "hold") == 0) {
    return hold(argv[2], (int) strtol(argv[3], NULL, 16), argv[4][0], atoi(argv[5]));
  }
  if (argc == 6 && strcmp(argv[1], "self") == 0 && (strcmp(argv[5], "leave") == 0 || strcmp(argv[5], "remove") == 0)) {
    return own(argv[2], (int) strtol(argv[3], NULL, 16), argv[4][0], strcmp(argv[5], "leave") == 0);
  }
  if (argc == 5 && strcmp(argv[1], "once") == 0) {
    return once(argv[2], (int) strtol(argv[3], NULL, 16), argv[4][0]);
  }
  if (argc == 5 && strcmp(argv[1], "make") == 0) {
    return make(argv[2], (int) strtol(argv[3], NULL, 16), argv[4][0]);
  }
  if (argc == 6 && strcmp(argv[1], "exclusive") == 0) {
    return exclusive(argv[2], argv[3], (int) strtol(argv[4], NULL, 16), argv[5][0]);
  }
  if (argc == 3 && (strcmp(argv[1], "reach") == 0 || strcmp(argv[1], "remove") == 0 || strcmp(argv[1], "present") == 0)) {
    struct objects objects;
    if (read_created(argv[2], &objects) != 0) {
      printf("UNREADABLE %s\n", argv[2]);
      return 66;
    }
    if (strcmp(argv[1], "reach") == 0) {
      reach_all(&objects, stdout, "REACH");
    } else if (strcmp(argv[1], "remove") == 0) {
      remove_all(&objects, stdout, "REMOVE");
    } else {
      left(&objects);
    }
    return 0;
  }
  fprintf(stderr, "usage: hold <dir> <seed> <role> <copies> | self <dir> <seed> <role> leave|remove | make <dir> <seed> <role>"
      " | once <dir> <seed> <role> | exclusive <record> <dir> <seed> <role> | reach <record> | remove <record> | present <record>\n");
  return 64;
}
