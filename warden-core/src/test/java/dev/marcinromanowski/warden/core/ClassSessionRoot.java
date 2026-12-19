package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

public final class ClassSessionRoot implements BeforeAllCallback, AfterAllCallback {

  private static final Duration GUARDS_SETTLE = Duration.ofSeconds(1);
  private static final ExtensionContext.Namespace THREADS = ExtensionContext.Namespace.create(ClassSessionRoot.class);

  @Override
  public void beforeAll(ExtensionContext context) {
    TestLaunchServices.classStarted();
    context.getStore(THREADS)
        .put(context.getUniqueId(), WardenThreads.live());
  }

  @Override
  @SuppressWarnings("unchecked")
  public void afterAll(ExtensionContext context) throws IOException {
    List<LiveThread> before = (List<LiveThread>) context.getStore(THREADS)
        .get(context.getUniqueId());
    List<String> guards = WardenThreads.leftSince(before, GUARDS_SETTLE)
        .stream()
        .filter(name -> name.startsWith("warden-sandbox-control-plane-bind-guard"))
        .toList();
    Optional<Path> ended = TestLaunchServices.classEnded();
    if (ended.isPresent()) {
      Path root = ended.orElseThrow();
      List<String> sessions = sessionsLeftIn(root);
      if (!sessions.isEmpty()) {
        System.out.println("ClassSessionRoot: " + context.getDisplayName() + " left " + sessions.size() + " sessions in " + root + ": "
            + sessions);
      }
      deleteTree(root);

      assertThat(Files.exists(root, LinkOption.NOFOLLOW_LINKS))
          .isFalse();
    }
    assertThat(guards)
        .isEmpty();
  }

  private static List<String> sessionsLeftIn(Path root) throws IOException {
    try (Stream<Path> walked = Files.walk(root)) {
      return walked.filter(entry -> entry.getFileName()
              .toString()
              .startsWith("ws-"))
          .map(entry -> entry.getFileName() + (Files.exists(entry.resolve(MacOsSessionMetadata.FILE_NAME), LinkOption.NOFOLLOW_LINKS)
              ? " with its record" : " without a record"))
          .toList();
    }
  }

  static void deleteTree(Path root) throws IOException {
    List<Path> entries;
    try (Stream<Path> walked = Files.walk(root)) {
      entries = walked.sorted(Comparator.reverseOrder())
          .toList();
    }
    for (Path entry : entries) {
      Files.delete(entry);
    }
  }
}
