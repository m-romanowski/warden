package dev.marcinromanowski.warden.core;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

final class ResidualThreads {
  final CountDownLatch releaseFirst = new CountDownLatch(1);
  final AtomicReference<Throwable> firstThrew = new AtomicReference<>();
  final AtomicReference<Throwable> secondThrew = new AtomicReference<>();
  Thread first;
  Thread second;
}
