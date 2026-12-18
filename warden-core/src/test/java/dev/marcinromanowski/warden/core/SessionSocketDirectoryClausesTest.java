package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SessionSocketDirectoryClausesTest {

  private static final String DATA_VOLUME = "/System/Volumes/Data";

  @ParameterizedTest
  @ValueSource(strings = {"plain", "q\"uote", "back\\slash", "new\nline", "carriage\rreturn", "tab\tbed",
      "zażółć", "über", "semi;colon)(allow default", "hex\\x41escape", "trailing\\"})
  void everyClauseReadsAsOneSbplFormNamingTheDirectoryOrOneOfItsAncestorsExactly(String name) {
    Path directory = Path.of("/review", name, "ws-1");

    List<SbplForm> forms = forms(SessionSocketDirectory.clauses(directory));

    assertThat(forms)
        .hasSize(13 + 3 * 4);
    assertThat(forms.get(3)
        .strings())
        .containsExactly(directory.getParent()
            .toString());
    assertThat(forms.subList(4, 12))
        .allSatisfy(form -> assertThat(form.strings())
            .containsOnly(directory.toString()));
    assertThat(forms.getFirst()
        .strings())
        .containsExactly(directory.toString());
    assertThat(forms.get(1)
        .strings())
        .containsExactly(directory.getParent()
            .toString(), directory.toString());
    List<String> ancestors = List.of(directory.toString(), directory.getParent()
        .toString(), "/review", "/");
    for (int index = 0; index < ancestors.size(); index++) {
      assertThat(forms.get(12 + 3 * index)
          .strings())
          .containsExactly(ancestors.get(index));
      assertThat(forms.get(13 + 3 * index)
          .strings())
          .containsExactly(ancestors.get(index));
    }
  }

  @Test
  void createPublishesTheCanonicalDirectoryOfSymlinkedParent(@TempDir Path temporary) throws IOException {
    Path real = Files.createDirectory(temporary.toRealPath()
        .resolve("real"));
    Path link = Files.createSymbolicLink(temporary.resolve("link"), real);

    SessionSocketDirectory directory = SessionSocketTestSupport.directory(link);
    try {
      assertThat(directory.path()
          .getParent())
          .isEqualTo(real);
      assertThat(Files.getPosixFilePermissions(directory.path()))
          .isEqualTo(PosixFilePermissions.fromString("rwx------"));
    } finally {
      TestSessions.deleteOwnerless(directory.path());
    }
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void createPublishesTheSpellingSeatbeltMatchesForParentNamedThroughTheDataVolume(@TempDir Path temporary)
      throws IOException {
    Path canonical = temporary.toRealPath();
    Path dataVolumeSpelling = Path.of(DATA_VOLUME + canonical);

    SessionSocketDirectory directory = SessionSocketTestSupport.directory(dataVolumeSpelling);
    try {
      assertThat(directory.path()
          .getParent())
          .isEqualTo(canonical);
    } finally {
      TestSessions.deleteOwnerless(directory.path());
    }
  }

  @Test
  void missingParentRefusesWithTheEstablishmentException(@TempDir Path temporary) {
    assertThatThrownBy(() -> SessionSocketDirectory.create(temporary.resolve("absent"), _ -> {}))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Failed to create session socket directory")
        .hasCauseInstanceOf(java.nio.file.NoSuchFileException.class);
  }

  @Test
  void closeRemovesPlantedLinksAndSubdirectoriesWithoutFollowingThemAndIsQuietTheSecondTime(@TempDir Path temporary)
      throws IOException {
    Path victim = Files.createDirectory(temporary.resolve("victim"));
    Files.writeString(victim.resolve("keep"), "keep");
    SessionSocketDirectory directory = SessionSocketTestSupport.directory(temporary);
    Files.createSymbolicLink(directory.path()
        .resolve("link"), victim);
    Files.createSymbolicLink(directory.path()
        .resolve("file-link"), victim.resolve("keep"));
    Files.createDirectories(directory.path()
        .resolve("sub/deeper"));
    Files.writeString(directory.path()
        .resolve("sub/deeper/file"), "x");

    TestSessions.deleteOwnerless(directory.path());
    TestSessions.deleteOwnerless(directory.path());

    assertThat(directory.path())
        .doesNotExist();
    assertThat(victim.resolve("keep"))
        .hasContent("keep");
  }

  private static List<SbplForm> forms(String text) {
    List<SbplForm> forms = new ArrayList<>();
    int depth = 0;
    List<String> strings = new ArrayList<>();
    int index = 0;
    while (index < text.length()) {
      char character = text.charAt(index);
      if (character == ';') {
        while (index < text.length() && text.charAt(index) != '\n') {
          index++;
        }
        continue;
      }
      if (character == '"') {
        StringBuilder decoded = new StringBuilder();
        index++;
        while (text.charAt(index) != '"') {
          char next = text.charAt(index);
          if (next == '\\') {
            char escaped = text.charAt(index + 1);
            decoded.append(switch (escaped) {
              case 'n' -> '\n';
              case 'r' -> '\r';
              case 't' -> '\t';
              case '\\' -> '\\';
              case '"' -> '"';
              default -> throw new IllegalStateException("unhandled escape \\" + escaped);
            });
            index += 2;
            continue;
          }
          decoded.append(next);
          index++;
        }
        strings.add(decoded.toString());
        index++;
        continue;
      }
      if (character == '(') {
        depth++;
      } else if (character == ')') {
        depth--;
        if (depth == 0) {
          forms.add(new SbplForm(List.copyOf(strings)));
          strings.clear();
        }
      }
      index++;
    }
    assertThat(depth)
        .isZero();
    return forms;
  }

}
