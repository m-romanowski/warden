package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

final class NetstatOutput {

  private static final String HEADER = "Proto Recv-Q Send-Q";

  private final List<String> rows = new ArrayList<>();
  private boolean headerSeen;
  private IOException readFailure;

  void readFrom(InputStream stream, Predicate<String> wanted) {
    try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.ISO_8859_1))) {
      for (String line = reader.readLine(); line != null; line = reader.readLine()) {
        if (line.startsWith(HEADER)) {
          headerSeen = true;
        } else if (wanted.test(line)) {
          rows.add(line);
        }
      }
    } catch (IOException failure) {
      readFailure = failure;
    }
  }

  List<String> rows() throws IOException {
    if (readFailure != null) {
      throw new IOException("its output could not be read", readFailure);
    }
    if (!headerSeen) {
      throw new IOException("it printed no header");
    }
    return List.copyOf(rows);
  }

  static void readErrors(InputStream stream, StringBuilder errors, int kept) {
    try (stream) {
      byte[] chunk = new byte[kept];
      for (int read = stream.read(chunk); read >= 0; read = stream.read(chunk)) {
        if (errors.length() < kept) {
          errors.append(new String(chunk, 0, read, StandardCharsets.ISO_8859_1));
        }
      }
    } catch (IOException failure) {
      errors.append("its stderr could not be read: ")
          .append(failure);
    }
  }
}
