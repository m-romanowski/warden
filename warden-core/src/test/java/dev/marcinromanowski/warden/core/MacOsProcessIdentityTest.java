package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class MacOsProcessIdentityTest {
  @Test
  void reusingTheSamePidWithAnotherBirthDoesNotIdentifyTheHelper() {
    ProcessHandle original = ProcessHandle.current();
    Instant birth = original.info()
        .startInstant()
        .orElseThrow();
    var helper = new MacOsProcessIdentity(original, birth);
    assertThat(helper.matches(candidate(original.pid(), Optional.of(birth.plusSeconds(1))))).isFalse();
    assertThat(helper.matches(candidate(original.pid(), Optional.empty()))).isFalse();
    assertThat(helper.matches(candidate(original.pid(), Optional.of(birth)))).isTrue();
  }

  private static ProcessHandle candidate(long pid, Optional<Instant> birth) {
    ProcessHandle.Info info = (ProcessHandle.Info) Proxy.newProxyInstance(ProcessHandle.Info.class.getClassLoader(),
        new Class<?>[] {ProcessHandle.Info.class}, (_, method, _) -> {
          if (method.getName()
              .equals("startInstant")) {
            return birth;
          }
          throw new UnsupportedOperationException(method.getName());
        });
    return (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(),
        new Class<?>[] {ProcessHandle.class}, (_, method, _) -> switch (method.getName()) {
          case "pid" -> pid;
          case "info" -> info;
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }
}
