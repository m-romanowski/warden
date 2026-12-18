package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

final class RecordAcquireMain {

  private RecordAcquireMain() {}

  public static void main(String[] args) {
    System.out.println(TestLeases.answer(Path.of(args[0])));
  }
}
