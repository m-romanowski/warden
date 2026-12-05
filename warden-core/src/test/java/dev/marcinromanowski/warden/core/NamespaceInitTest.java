package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class NamespaceInitTest {

  @TempDir
  private Path proc;

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "no namespace pids line|Name:\\tsh\\nThreads:\\t1\\n|false",
      "one level|Name:\\tsh\\nNSpid:\\t42\\n|false",
      "init of a child namespace|Name:\\tbwrap\\nNSpid:\\t42\\t1\\n|true",
      "second process of a child namespace|Name:\\tsh\\nNSpid:\\t43\\t2\\n|false",
      "init of the innermost of nested namespaces|Name:\\tbwrap\\nNSpid:\\t42\\t7\\t1\\n|true",
      "init of a middle namespace only|Name:\\tbwrap\\nNSpid:\\t42\\t1\\t7\\n|false",
      "empty namespace pids line|Name:\\tsh\\nNSpid:\\n|false",
  })
  void namespacePidsLineDecidesTheInitByItsInnermostLevel(String shape, String status, boolean init) throws IOException {
    Path task = Files.createDirectories(proc.resolve("42"));
    Files.writeString(task.resolve("status"), status.translateEscapes());

    assertThat(new NamespaceInit(proc).is(42))
        .isEqualTo(init);
    assertThat(NamespaceInit.namesInit(status.translateEscapes()))
        .isEqualTo(init);
  }

  @Test
  void processWhoseStatusCannotBeReadIsNoInit() {
    assertThat(new NamespaceInit(proc).is(42))
        .isFalse();
  }
}
