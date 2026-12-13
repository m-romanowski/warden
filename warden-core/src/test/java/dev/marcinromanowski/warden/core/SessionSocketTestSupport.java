package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

final class SessionSocketTestSupport {

  private SessionSocketTestSupport() {}

  static SessionSocketDirectory directory(Path parent) throws IOException {
    return SessionSocketDirectory.create(ResolvedDenySpellings.asTheKernelNamesIt(parent.toRealPath()), _ -> {});
  }

  static OsSandboxedProcess sandboxed(Process process, SandboxProxyServer proxy, Path profile, SessionSocketDirectory directory,
      SandboxTimeouts timeouts) {
    return OsSandboxedProcess.inSession(process, TestReservations.unbudgeted(proxy), new SeatbeltSessionFiles(profile,
        Optional.of(directory)), Optional.empty(), SessionOutbox.handedOver(_ -> {}, timeouts), timeouts,
        TestHostTools.netstatQueries(timeouts));
  }

  static SandboxProxyServer proxy(String hint, Consumer<String> diagnostics) {
    return SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), hint, diagnostics,
        NowhereResolver.resolver(), SandboxProxyServer.newServer());
  }

  static OsSandboxedProcessLauncher launcher(Consumer<String> diagnostics, Path root, UnaryOperator<String> transform) {
    return MacOsLaunchers.of(diagnostics, root, transform, SeatbeltProfileValidator::verify,
        (_, _, _, _, enroll) -> {
          enroll.accept(42);
          return new StubProcess();
        }, new StubDirectoryAcl(), StubMacOsLaunchAccess::new);
  }

  static void requireExternalRelocationRefusal(String mover, String moverLog, java.io.UncheckedIOException failure) {
    assertThat(mover)
        .isEqualTo("unsandboxed");
    assertThat(moverLog)
        .contains("MOVED OK");
    assertThat(failure)
        .hasMessage("Cannot verify macOS session signature files")
        .hasCauseInstanceOf(java.nio.file.NoSuchFileException.class);
  }

}
