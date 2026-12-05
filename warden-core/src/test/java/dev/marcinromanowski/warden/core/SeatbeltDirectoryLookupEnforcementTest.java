package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltDirectoryLookupEnforcementTest {

  private static final String USER = System.getProperty("user.name");
  private static final String PROBE =
      """
      #include <arpa/inet.h>
      #include <netdb.h>
      #include <pwd.h>
      #include <stdio.h>
      #include <string.h>
      #include <unistd.h>
      int main(int argc, char **argv) {
        for (int i = 1; i + 1 < argc; i += 2) {
          if (strcmp(argv[i], "pid") == 0) {
            printf("pid %s=%d\\n", argv[i + 1], getpid());
          } else if (strcmp(argv[i], "pw") == 0) {
            struct passwd *entry = getpwnam(argv[i + 1]);
            if (entry) {
              printf("pw %s=%s:%d:%s\\n", argv[i + 1], entry->pw_name, entry->pw_uid, entry->pw_dir);
            } else {
              printf("pw %s=(null)\\n", argv[i + 1]);
            }
          } else {
            struct addrinfo hints = {0};
            struct addrinfo *result = NULL;
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            printf("dns %s=%d\\n", argv[i + 1], getaddrinfo(argv[i + 1], NULL, &hints, &result));
          }
        }
        return 0;
      }
      """;

  private Path workspace;
  private Path probe;

  @BeforeEach
  void compileProbe(@TempDir Path workspaceParameter) throws IOException {
    workspace = workspaceParameter.toRealPath();
    probe = ServiceRoutes.compile(workspace, "directory-lookup", PROBE);
  }

  @Test
  void directoryLookupAnswersThePayloadTheUserRecordsItAnswersOutside() throws IOException {
    List<String> lookups = List.of("pw", USER, "pw", "root");

    String outside = outside(lookups);
    String inside = inside(SeatbeltServiceGrants.DECIDED, lookups);
    SeatbeltServiceGrants none = ServiceGrants.without(SeatbeltServiceGrants.DECIDED, List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP));
    String withoutTheService = inside(none, lookups);
    System.out.println("[directory lookup] outside=" + outside + " inside=" + inside + " without=" + withoutTheService);

    assertThat(outside)
        .contains("pw " + USER + "=" + USER + ":")
        .contains("pw root=root:0:/var/root");
    assertThat(inside)
        .isEqualTo(outside);
    assertThat(withoutTheService)
        .contains("pw " + USER + "=(null)")
        .contains("pw root=(null)");
  }

  @Test
  void networkDenyResolvesNoHostNameForThePayloadUnderTheDecidedGrantsOrEveryService() throws IOException {
    String name = guestsOwnName();
    List<String> lookups = List.of("dns", name);
    List<String> outsideLookups = new ArrayList<>(List.of("pid", "outside"));
    outsideLookups.addAll(lookups);

    String outside = outside(outsideLookups);
    String decided = inside(SeatbeltServiceGrants.DECIDED, lookups);
    String everyService = inside(ServiceGrants.BEFORE_THE_ALLOWLIST, lookups);
    System.out.println("[network deny dns] outside=" + outside + " decided=" + decided + " every service=" + everyService);

    assertThat(outside)
        .matches("pid outside=[0-9]+\ndns " + Pattern.quote(name) + "=0\n");
    assertThat(List.of(decided, everyService))
        .allSatisfy(inside -> assertThat(inside)
            .startsWith("dns " + name + "=")
            .isNotEqualTo("dns " + name + "=0\n"));
  }

  private static String guestsOwnName() throws IOException {
    return TestProcesses.run(List.of("/usr/sbin/scutil", "--get", "LocalHostName"))
        .output()
        .strip() + ".local";
  }

  private String outside(List<String> lookups) throws IOException {
    List<String> command = new ArrayList<>(List.of(probe.toString()));
    command.addAll(lookups);
    return TestProcesses.run(command)
        .output();
  }

  private String inside(SeatbeltServiceGrants grants, List<String> lookups) throws IOException {
    List<String> command = new ArrayList<>(List.of(probe.toString()));
    command.addAll(lookups);
    return ServiceRoutes.launch(grants, workspace, ServiceRoutes.workspaceRules(workspace), List.of(), Map.of(), command)
        .output();
  }
}
