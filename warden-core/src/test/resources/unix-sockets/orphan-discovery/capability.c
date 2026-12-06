#include <bsm/audit.h>
#include <errno.h>
#include <limits.h>
#include <libproc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

struct identity_record {
  uint8_t executable[16];
  uint64_t unique, parent_unique;
  int32_t version, parent_version;
  uint64_t reserved[2];
};
_Static_assert(sizeof(struct identity_record) == 56, "identity layout");
int main(int argc, char **argv) {
  alarm(3);
  if (argc > 2) return 64;
  pid_t target = getpid();
  if (argc == 2) {
    char *end = NULL;
    errno = 0;
    long value = strtol(argv[1], &end, 10);
    if (errno || !end || *end || value <= 0 || value > INT_MAX) return 64;
    target = (pid_t)value;
  }
  struct identity_record identity = {0};
  errno = 0;
  int bytes = proc_pidinfo(target, 17, 0, &identity, sizeof(identity));
  int identity_error = errno;
  auditinfo_addr_t audit = {0};
  int read_result = -2, read_error = 0, original_asid = 0;
  int create_result = -2, create_error = 0;
  if (argc == 1) {
    errno = 0;
    read_result = getaudit_addr(&audit, sizeof(audit));
    read_error = errno;
    original_asid = audit.ai_asid;
    audit.ai_asid = AU_ASSIGN_ASID;
    audit.ai_flags = 0;
    errno = 0;
    create_result = read_result ? -2 : setaudit_addr(&audit, sizeof(audit));
    create_error = errno;
  }
  printf("{\"pid\":%d,\"uid\":%d,\"identity_bytes\":%d,\"identity_errno\":%d,"
      "\"unique\":%llu,\"parent_unique\":%llu,\"version\":%d,\"parent_version\":%d,"
      "\"audit_read\":%d,\"audit_read_errno\":%d,\"original_asid\":%d,"
      "\"new_audit_session\":%d,\"new_audit_session_errno\":%d}\n",
      target, geteuid(), bytes, identity_error, (unsigned long long)identity.unique,
      (unsigned long long)identity.parent_unique, identity.version, identity.parent_version,
      read_result, read_error, original_asid, create_result, create_error);
  return bytes == sizeof(identity) ? 0 : 1;
}
