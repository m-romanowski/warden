package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.jar.JarFile;
import org.junit.jupiter.api.Test;

class CoreJarManifestTest {

  @Test
  void coreJarNamesTheModuleTheNativeAccessFlagCanName() throws IOException {
    try (JarFile jar = new JarFile(System.getProperty("warden.coreJar"))) {
      assertThat(jar.getManifest()
          .getMainAttributes()
          .getValue("Automatic-Module-Name"))
          .isEqualTo("dev.marcinromanowski.warden.core");
    }
  }
}
