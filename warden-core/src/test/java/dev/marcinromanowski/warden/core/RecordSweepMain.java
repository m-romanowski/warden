package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

final class RecordSweepMain {

  private RecordSweepMain() {}

  public static void main(String[] args) {
    SecondLoaderSweepMain.sweep(Path.of(args[0]), line -> System.out.println("SWEPT " + line));
    System.out.println("SWEEP DONE");
  }
}
