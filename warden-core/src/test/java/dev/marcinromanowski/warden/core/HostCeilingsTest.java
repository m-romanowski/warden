package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

class HostCeilingsTest {

  private static final String MAC_OS = "darwin-arm64";
  private static final Map<String, Long> STOCK_MAC = Map.of("kern.maxfilesperproc", 61_440L, "kern.num_taskthreads", 4_096L);

  @Test
  void readsTheSmallerDescriptorLimitAndTheTaskThreadCeilingOnMacOs() {
    assertThat(HostCeilings.read(MAC_OS, 1_048_576, answering(STOCK_MAC)))
        .isEqualTo(new HostCeilings(61_440, OptionalLong.of(4_096)));
    assertThat(HostCeilings.read(MAC_OS, 10_240, answering(STOCK_MAC)))
        .isEqualTo(new HostCeilings(10_240, OptionalLong.of(4_096)));
  }

  @Test
  void keepsTheJvmLimitAndNoThreadCeilingWhereSysctlAnswersNothing() {
    assertThat(HostCeilings.read(MAC_OS, 10_240, answering(Map.of())))
        .isEqualTo(new HostCeilings(10_240, OptionalLong.empty()));
  }

  @Test
  void asksNoSysctlOnLinux() {
    List<String> asked = new ArrayList<>();
    Function<String, OptionalLong> sysctl = name -> {
      asked.add(name);
      return OptionalLong.of(1);
    };

    assertThat(HostCeilings.read("linux-x64", 524_288, sysctl))
        .isEqualTo(new HostCeilings(524_288, OptionalLong.empty()));
    assertThat(asked)
        .isEmpty();
  }

  private static Function<String, OptionalLong> answering(Map<String, Long> values) {
    return name -> values.containsKey(name) ? OptionalLong.of(values.get(name)) : OptionalLong.empty();
  }
}
