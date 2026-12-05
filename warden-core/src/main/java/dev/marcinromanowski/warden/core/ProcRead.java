package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

record ProcRead(Optional<String> content, boolean gone, String failure) {

  private static final Map<String, String> ERRNO_OF_THE_REASON = Map.of(
      "No such process", "ESRCH",
      "Too many open files", "EMFILE",
      "Too many open files in system", "ENFILE",
      "Cannot allocate memory", "ENOMEM"
  );

  static ProcRead of(ProcFile files, Path file) {
    try {
      return new ProcRead(Optional.of(files.read(file)), false, "");
    } catch (NoSuchFileException absent) {
      return new ProcRead(Optional.empty(), true, "ENOENT");
    } catch (AccessDeniedException denied) {
      return new ProcRead(Optional.empty(), false, "EACCES");
    } catch (FileSystemException refused) {
      String errno = ERRNO_OF_THE_REASON.getOrDefault(String.valueOf(refused.getReason()), String.valueOf(refused.getReason()));
      return new ProcRead(Optional.empty(), errno.equals("ESRCH"), errno);
    } catch (IOException unreadable) {
      if ("No such process".equals(unreadable.getMessage())) {
        return new ProcRead(Optional.empty(), true, "ESRCH");
      }
      return new ProcRead(Optional.empty(), false, String.valueOf(unreadable));
    } catch (RuntimeException unreadable) {
      return new ProcRead(Optional.empty(), false, String.valueOf(unreadable));
    }
  }

  boolean read() {
    return content.isPresent();
  }

  String text() {
    return content.orElseThrow();
  }
}
