package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MacOsDirectoryAclTest {

  @ParameterizedTest
  @ValueSource(strings = {"+", "@"})
  void aclEntriesAreRecognizedEvenWhenExtendedAttributesReplaceThePlusMarker(String marker) {
    List<List<String>> commands = new ArrayList<>();
    MacOsDirectoryAcl acl = new MacOsDirectoryAcl(command -> {
      commands.add(command);
      return "drwx------" + marker + " 2 501 0 64 Oct 29 17:25 /p\n"
          + " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C inherited allow list,search,file_inherit,directory_inherit\n";
    });

    assertThat(acl.hasEntries(Path.of("/p")))
        .isTrue();
    assertThat(commands)
        .containsExactly(List.of("/bin/ls", "-ldneB", "/p"));
  }

  @Test
  void extendedAttributesAndEscapedFileNamesAloneAreNotAclEntries() {
    MacOsDirectoryAcl acl = new MacOsDirectoryAcl(_ -> "drwx------@ 2 501 0 64 Oct 29 17:25 /p" + "\\" + "012 0: filename");

    assertThat(acl.hasEntries(Path.of("/p")))
        .isFalse();
  }

  @Test
  void inheritedEntriesAreRemovedThroughTheFixedSystemTool() {
    List<List<String>> commands = new ArrayList<>();
    MacOsDirectoryAcl acl = new MacOsDirectoryAcl(command -> {
      commands.add(command);
      return "";
    });

    acl.removeInherited(Path.of("/p/d"));

    assertThat(commands)
        .containsExactly(List.of("/bin/chmod", "-N", "/p/d"));
  }

  @Test
  void oneListingChecksEveryMarkerAndFindsAnAclOnTheLastFile() {
    List<List<String>> commands = new ArrayList<>();
    MacOsDirectoryAcl acl = new MacOsDirectoryAcl(command -> {
      commands.add(command);
      return "-rw------- 1 501 20 0 Nov 10 15:00 /p/first\n"
          + "-rw-------+ 1 501 20 0 Nov 10 15:00 /p/last\n 0: everyone allow read\n";
    });

    assertThat(acl.hasEntries(List.of(Path.of("/p/first"), Path.of("/p/last"))))
        .isTrue();
    assertThat(commands)
        .containsExactly(List.of("/bin/ls", "-ldneB", "/p/first", "/p/last"));
  }

}
