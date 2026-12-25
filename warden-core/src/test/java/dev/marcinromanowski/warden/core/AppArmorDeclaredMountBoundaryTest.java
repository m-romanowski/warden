package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AppArmorDeclaredMountBoundaryTest {

  @Test
  void refusesTheDeclaredMountSpelledThroughLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);

    assertThatThrownBy(() -> AppArmorProfileGenerator.requireEveryDeclaredMountNamedAsResolved(
        List.of(PathMount.readOnly(base.resolve("link")))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE)
        .hasMessageContaining(real.toString())
        .hasMessageContaining("Look from outside the sandbox where the link")
        .hasMessageContaining("only if it is the one you meant");
  }

  @Test
  void refusesTheDeclaredMountNothingResolves(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();

    assertThatThrownBy(() -> AppArmorProfileGenerator.requireEveryDeclaredMountNamedAsResolved(
        List.of(PathMount.readWrite(base.resolve("absent")))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
        .hasMessageContaining("names nothing this machine can resolve");
  }

  @Test
  void carriesTheDeclaredMountAlreadySpelledAsResolved(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));

    assertThatCode(() -> AppArmorProfileGenerator.requireEveryDeclaredMountNamedAsResolved(
        List.of(PathMount.readOnly(real))
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesTheSandboxRootNothingResolves(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();

    assertThatThrownBy(() -> AppArmorProfileGenerator.requireEveryBindResolves(
        base.resolve("absent"), List.of()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
        .hasMessageContaining("sandbox root at");
  }

  @Test
  void carriesTheSandboxRootAndMountThatBothResolve(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path mount = Files.createDirectory(base.resolve("mount"));

    assertThatCode(() -> AppArmorProfileGenerator.requireEveryBindResolves(
        base, List.of(PathMount.readOnly(mount))
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesThePairThisMachineDisagreesWith(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path harmless = Files.createDirectory(base.resolve("harmless"));
    Path root = base.resolve("root");
    Files.createSymbolicLink(root, harmless);

    assertThatThrownBy(() -> BindSpellings.of(root, Path.of("/usr/lib")))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE)
        .hasMessageContaining("/usr/lib");
    assertThatThrownBy(() -> BindSpellings.of(root, root))
        .isInstanceOf(SandboxRuleRejectedException.class);
    assertThatCode(() -> BindSpellings.of(root, harmless))
        .doesNotThrowAnyException();
  }

  @Test
  void carriesThePairForTheNameThisMachineCannotResolve(@TempDir Path raw) throws IOException {
    Path absent = raw.toRealPath()
        .resolve("absent");

    assertThatCode(() -> BindSpellings.of(absent, absent))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesTheSandboxRootSpelledThroughLinkOntoTheSessionStore(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path store = Files.createDirectory(base.resolve("sessions"));
    Files.createSymbolicLink(base.resolve("root"), store);

    assertThatThrownBy(() -> BwrapArgvGenerator.rejectIfItShadowsThisGeneratorsOwnSetup(
        base.resolve("root"), "sandbox root", store
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("would expose " + store);
  }

  @Test
  void refusesTheSandboxRootAtTheNameTheSessionStoreResolvesTo(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path store = Files.createDirectory(base.resolve("real-sessions"));
    Path storeSpelledThroughLink = base.resolve("sessions");
    Files.createSymbolicLink(storeSpelledThroughLink, store);

    assertThatThrownBy(() -> BwrapArgvGenerator.rejectIfItShadowsThisGeneratorsOwnSetup(
        store, "sandbox root", storeSpelledThroughLink
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("would expose");
  }

  @Test
  void carriesTheSandboxRootBesideTheStoreNeitherSpellingReaches(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path store = Files.createDirectory(base.resolve("sessions"));
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    Files.createSymbolicLink(base.resolve("root"), elsewhere);

    assertThatCode(() -> BwrapArgvGenerator.rejectIfItShadowsThisGeneratorsOwnSetup(
        base.resolve("root"), "sandbox root", store
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesTheSandboxRootSpelledThroughLinkOntoWardensOwnSetup(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createSymbolicLink(base.resolve("root"), Path.of("/dev"));

    assertThatThrownBy(() -> BwrapArgvGenerator.rejectIfItShadowsThisGeneratorsOwnSetup(
        base.resolve("root"), "sandbox root"
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("/dev");
  }

  @Test
  void carriesTheSandboxRootSpelledThroughLinkOntoAnOrdinaryDirectory(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("root"), real);

    assertThatCode(() -> BwrapArgvGenerator.rejectIfItShadowsThisGeneratorsOwnSetup(
        base.resolve("root"), "sandbox root"
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void namesBothSpellingsOneBindCanBeMatchedUnder(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);

    assertThat(BindSpellings.reachedBy(base.resolve("link")))
        .containsExactly(base.resolve("link"), real);
    assertThat(BindSpellings.reachedBy(real))
        .containsExactly(real);
    assertThat(BindSpellings.reachedBy(base.resolve("absent")))
        .containsExactly(base.resolve("absent"));
  }

  @Test
  void refusesTheDeclaredMountResolvingUnderTheBootstrapGrants(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createSymbolicLink(base.resolve("tolib"), Path.of("/usr/lib"));

    assertThatThrownBy(() -> AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        base, base, List.of(PathMount.readOnly(base.resolve("tolib")))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("/usr/lib");
  }
}
