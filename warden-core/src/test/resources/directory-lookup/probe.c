#include <arpa/inet.h>
#include <netdb.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  for (int i = 1; i + 1 < argc; i += 2) {
    if (strcmp(argv[i], "pid") == 0) {
      printf("pid %s=%d\n", argv[i + 1], getpid());
    } else if (strcmp(argv[i], "pw") == 0) {
      struct passwd *entry = getpwnam(argv[i + 1]);
      if (entry) {
        printf("pw %s=%s:%d:%s\n", argv[i + 1], entry->pw_name, entry->pw_uid, entry->pw_dir);
      } else {
        printf("pw %s=(null)\n", argv[i + 1]);
      }
    } else {
      struct addrinfo hints = {0};
      struct addrinfo *result = NULL;
      hints.ai_family = AF_INET;
      hints.ai_socktype = SOCK_STREAM;
      int status = getaddrinfo(argv[i + 1], NULL, &hints, &result);
      printf("dns %s=%d\n", argv[i + 1], status);
      for (struct addrinfo *entry = result; entry != NULL; entry = entry->ai_next) {
        char address[INET_ADDRSTRLEN];
        struct sockaddr_in *socket = (struct sockaddr_in *)entry->ai_addr;
        if (inet_ntop(AF_INET, &socket->sin_addr, address, sizeof(address))) {
          printf("address %s=%s\n", argv[i + 1], address);
        }
      }
      if (result != NULL) freeaddrinfo(result);
    }
  }
  return 0;
}
