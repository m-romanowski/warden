package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

record NamespaceWalk(long visited, Duration took, boolean bounded, List<Object> found) {

  private static final Set<String> PRUNED = Set.of("proc", "sys", "dev");

  static NamespaceWalk over(Path namespaceRoot, List<Object> wanted, Duration limit) throws IOException {
    long began = System.nanoTime();
    long[] visited = {0};
    boolean[] bounded = {false};
    List<Object> found = new ArrayList<>();
    Files.walkFileTree(namespaceRoot, new SimpleFileVisitor<>() {
      @Override
      public FileVisitResult preVisitDirectory(Path directory, BasicFileAttributes attributes) {
        visited[0]++;
        if (System.nanoTime() - began > limit.toNanos()) {
          bounded[0] = true;
          return FileVisitResult.TERMINATE;
        }
        boolean topLevel = namespaceRoot.equals(directory.getParent());
        return topLevel && PRUNED.contains(directory.getFileName()
            .toString()) ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
      }

      @Override
      public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
        visited[0]++;
        if (attributes.isOther() && wanted.contains(attributes.fileKey())) {
          found.add(attributes.fileKey());
        }
        return FileVisitResult.CONTINUE;
      }

      @Override
      public FileVisitResult visitFileFailed(Path file, IOException unreadable) {
        return FileVisitResult.CONTINUE;
      }
    });
    return new NamespaceWalk(visited[0], Duration.ofNanos(System.nanoTime() - began), bounded[0], List.copyOf(found));
  }
}
