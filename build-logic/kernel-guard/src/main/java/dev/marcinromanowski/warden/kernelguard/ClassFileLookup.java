package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

final class ClassFileLookup implements AutoCloseable {

  private final List<Path> directories = new ArrayList<>();
  private final List<ZipFile> jars = new ArrayList<>();
  private final Map<String, Optional<ClassModel>> found = new HashMap<>();

  ClassFileLookup(Collection<Path> classpath) {
    for (Path entry : classpath) {
      if (Files.isDirectory(entry)) {
        directories.add(entry);
      } else if (Files.isRegularFile(entry)) {
        try {
          jars.add(new ZipFile(entry.toFile()));
        } catch (IOException notAJar) {
          continue;
        }
      }
    }
  }

  Optional<ClassModel> find(String binaryName) {
    return found.computeIfAbsent(binaryName, this::read);
  }

  private Optional<ClassModel> read(String binaryName) {
    String classFile = binaryName.replace('.', '/') + ".class";
    try {
      for (Path directory : directories) {
        Path candidate = directory.resolve(classFile);
        if (Files.isRegularFile(candidate)) {
          return Optional.of(ClassFile.of()
              .parse(Files.readAllBytes(candidate)));
        }
      }
      for (ZipFile jar : jars) {
        ZipEntry entry = jar.getEntry(classFile);
        if (entry != null) {
          try (var bytes = jar.getInputStream(entry)) {
            return Optional.of(ClassFile.of()
                .parse(bytes.readAllBytes()));
          }
        }
      }
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    return Optional.empty();
  }

  @Override
  public void close() {
    for (ZipFile jar : jars) {
      try {
        jar.close();
      } catch (IOException ignored) {
        continue;
      }
    }
  }
}
