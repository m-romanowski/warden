package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.NoSuchFileException;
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
    return TestSessions.inDirectory(directory.path(), process, TestReservations.unbudgeted(proxy), profile,
        SessionOutbox.handedOver(_ -> {}, timeouts), timeouts, TestHostTools.netstatQueries(timeouts));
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

  static void requireExternalRelocationUnconfirmed(SandboxEndUnconfirmedException unconfirmed) {
    assertThat(unconfirmed)
        .isNotNull()
        .hasCauseInstanceOf(NoSuchFileException.class);
    assertThat(unconfirmed.reason())
        .isEqualTo(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED);
    assertThat(unconfirmed.scan()
        .kind())
        .isEqualTo(SandboxEndScanKind.NOT_RUN);
    assertThat(unconfirmed.pids())
        .isEmpty();
  }

}
