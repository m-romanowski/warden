package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

record LedgerAndSessions(long descriptors, long threads, List<Path> sessionFiles) {

  static LedgerAndSessions now() {
    ProxyBudgetLedger ledger = ProxyBudgetLedger.ofThisLoader();
    try (Stream<Path> files = Files.walk(TestLaunchServices.sessionRoot())) {
      return new LedgerAndSessions(ledger.reservedDescriptors(), ledger.reservedThreads(), files.sorted()
          .toList());
    } catch (IOException unread) {
      throw new UncheckedIOException(unread);
    }
  }
}
