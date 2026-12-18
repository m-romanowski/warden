package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.function.Consumer;

final class SessionSocketDirectory {

  static final String ENVIRONMENT_NAME = "WARDEN_SOCKET_DIR";
  private static final SecureRandom NAMES = new SecureRandom();

  private final Path path;

  private SessionSocketDirectory(Path path) {
    this.path = path;
  }

  static SessionSocketDirectory create(Path verifiedParent, Consumer<Path> finish) {
    Path created = null;
    SessionSocketDirectory directory = null;
    try {
      created = createShortDirectory(verifiedParent);
      directory = new SessionSocketDirectory(ResolvedDenySpellings.asTheKernelNamesIt(created.toRealPath()));
      if (!directory.path()
          .getParent()
          .equals(verifiedParent)) {
        throw new SandboxEstablishmentException("Session socket directory no longer has its verified parent: " + verifiedParent);
      }
      finish.accept(directory.path());
      return directory;
    } catch (IOException failure) {
      SandboxEstablishmentException refusal = new SandboxEstablishmentException("Failed to create session socket directory", failure);
      removeFailedDirectory(directory, created, refusal);
      throw refusal;
    } catch (RuntimeException | Error failure) {
      removeFailedDirectory(directory, created, failure);
      throw failure;
    }
  }

  private static Path createShortDirectory(Path parent) throws IOException {
    FileAlreadyExistsException collision = null;
    for (int attempt = 0; attempt < 10; attempt++) {
      Path candidate = parent.resolve("ws-" + "%13s".formatted(Long.toUnsignedString(NAMES.nextLong(), 36))
          .replace(' ', '0'));
      try {
        return Files.createDirectory(candidate, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
      } catch (FileAlreadyExistsException failure) {
        collision = failure;
      }
    }
    throw new IOException("Failed to allocate a unique session socket directory", collision);
  }

  private static void removeFailedDirectory(SessionSocketDirectory directory, Path created, Throwable primary) {
    if (directory != null) {
      LaunchCleanup.releaseOnto(primary, () -> deleteUnowned(directory.path()));
      return;
    }
    if (created != null) {
      LaunchCleanup.releaseOnto(primary, () -> deleteUnowned(created));
    }
  }

  private static void deleteUnowned(Path path) {
    deleteTree(path, null);
  }

  Path path() {
    return path;
  }

  static String clauses(Path directory) {
    return filesystemGrant(directory) + restrictions(directory);
  }

  static String filesystemGrant(Path directory) {
    return "(allow file-read* file-write* (subpath " + SbplString.literal(directory.toString()) + "))\n";
  }

  static final String SPECIFIC_WRITES = SeatbeltFilePlace.DENIED_WRITES.replace("file-write* ", "");

  static String restrictions(Path directory) {
    String subpath = "(subpath " + SbplString.literal(directory.toString()) + ")";
    String grant =
        """
        (deny file-write* (require-all (subpath %2$s) (require-not %1$s)))
        (deny %3$s (require-all (subpath %2$s) (require-not %1$s)))
        (deny %4$s (subpath %2$s))
        (allow network-bind (local unix-socket %1$s))
        (allow network-outbound (remote unix-socket %1$s))
        (deny file-write-create (require-all (vnode-type SOCKET) (require-not %1$s)))
        (deny file-write-unlink (require-all (vnode-type SOCKET) (require-not %1$s)))
        (deny file-write-create (require-all %1$s (require-not (vnode-type SOCKET))))
        (deny file-link %1$s)
        (deny file-write-unlink %1$s)
        (deny file-write-acl file-write-mode file-write-flags file-write-owner %1$s)
        """
            .formatted(subpath, SbplString.literal(directory.getParent()
                .toString()), SPECIFIC_WRITES, SeatbeltFilePlace.DENIED_LINKS);
    StringBuilder locks = new StringBuilder();
    for (Path ancestor = directory; ancestor != null; ancestor = ancestor.getParent()) {
      String literal = "(literal " + SbplString.literal(ancestor.toString()) + ")";
      locks.append("(deny file-write-unlink file-clone (require-all (vnode-type DIRECTORY) ");
      locks.append(literal);
      locks.append("))\n");
      locks.append("(deny file-write-create ");
      locks.append(literal);
      locks.append(")\n");
      locks.append("(deny file-write-acl file-write-mode file-write-flags file-write-owner ");
      locks.append(literal);
      locks.append(")\n");
    }
    String monitorReadGuard =
        """
        (deny file-read-data file-read-xattr \
        (require-all (subpath %s) (require-not %s) (regex #"^.*/m[^/]*$") (require-not (vnode-type DIRECTORY))))
        """
            .formatted(SbplString.literal(directory.getParent()
            .toString()), subpath);
    return grant + locks + monitorReadGuard;
  }

  static void disown(MacOsSessionTeardown.PortsReleased proof) {
    Objects.requireNonNull(proof, "proof")
        .target()
        .owner()
        .removeOwnershipFiles();
  }

  static void delete(MacOsSessionTeardown.PortsReleased proof) {
    MacOsSessionTarget target = Objects.requireNonNull(proof, "proof")
        .target();
    deleteTree(target.directory(), target.owner());
  }

  static void deleteAbandoned(Path path, Consumer<Path> beforeEachDelete) throws IOException {
    Files.walkFileTree(path, new SimpleFileVisitor<>() {
      @Override
      public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
        beforeEachDelete.accept(file);
        Files.deleteIfExists(file);
        return FileVisitResult.CONTINUE;
      }

      @Override
      public FileVisitResult visitFileFailed(Path file, IOException failure) throws IOException {
        if (failure instanceof NoSuchFileException) {
          return FileVisitResult.CONTINUE;
        }
        throw failure;
      }

      @Override
      public FileVisitResult postVisitDirectory(Path directory, IOException failure) throws IOException {
        if (failure != null && !(failure instanceof NoSuchFileException)) {
          throw failure;
        }
        beforeEachDelete.accept(directory);
        Files.deleteIfExists(directory);
        return FileVisitResult.CONTINUE;
      }
    });
  }

  private static void deleteTree(Path path, MacOsSessionOwner owner) {
    deleteTree(path, owner, _ -> {});
  }

  static void deleteTree(Path path, MacOsSessionOwner owner, Consumer<Path> beforeEachDelete) {
    if (!Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    try {
      Files.walkFileTree(path, new SimpleFileVisitor<>() {
        @Override
        public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
          if (owner == null || !owner.ownershipFile(file)) {
            beforeEachDelete.accept(file);
            Files.deleteIfExists(file);
          }
          return FileVisitResult.CONTINUE;
        }

        @Override
        public FileVisitResult visitFileFailed(Path file, IOException failure) throws IOException {
          if (failure instanceof NoSuchFileException) {
            return FileVisitResult.CONTINUE;
          }
          throw failure;
        }

        @Override
        public FileVisitResult postVisitDirectory(Path directory, IOException failure) throws IOException {
          if (failure != null && !(failure instanceof NoSuchFileException)) {
            throw failure;
          }
          if (owner != null && directory.equals(path)) {
            owner.removeOwnershipFiles();
          }
          Files.deleteIfExists(directory);
          return FileVisitResult.CONTINUE;
        }
      });
    } catch (IOException failure) {
      throw new UncheckedIOException("Failed to delete session socket directory " + path, failure);
    }
  }
}
