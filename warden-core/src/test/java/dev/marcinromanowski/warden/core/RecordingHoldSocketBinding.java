package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

final class RecordingHoldSocketBinding implements HoldSocketBinding {

  private final List<String> calls = new ArrayList<>();
  private final Map<HoldSocketOption, Integer> readBack;
  private final int bindResult;
  private final int openResult;
  private final AtomicInteger binds = new AtomicInteger();
  private final int failedBinds;
  private final Map<HoldSocketOption, Boolean> lastSet = new EnumMap<>(HoldSocketOption.class);
  private final Deque<Integer> bindResults = new ArrayDeque<>();
  private final Map<Integer, Integer> closeResults = new HashMap<>();
  private int nextOpen;

  RecordingHoldSocketBinding(Map<HoldSocketOption, Integer> readBack, int openResult, int bindResult, int failedBinds) {
    this.readBack = Map.copyOf(readBack);
    this.openResult = openResult;
    this.bindResult = bindResult;
    this.failedBinds = failedBinds;
  }

  static RecordingHoldSocketBinding asSet() {
    return new RecordingHoldSocketBinding(Map.of(), 7, 0, 0);
  }

  static RecordingHoldSocketBinding opening(int first, Integer... binds) {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(), first, 0, 0);
    binding.nextOpen = first;
    binding.bindResults.addAll(Arrays.asList(binds));
    return binding;
  }

  synchronized RecordingHoldSocketBinding closingWith(int descriptor, int result) {
    closeResults.put(descriptor, result);
    return this;
  }

  synchronized List<String> calls() {
    return List.copyOf(calls);
  }

  @Override
  public synchronized int open(boolean ipv6) {
    calls.add("open " + (ipv6 ? "inet6" : "inet"));
    return nextOpen == 0 ? openResult : nextOpen++;
  }

  @Override
  public synchronized int set(int descriptor, HoldSocketOption option, boolean on) {
    calls.add("set " + descriptor + " " + option + " " + (on ? "on" : "off"));
    lastSet.put(option, on);
    return 0;
  }

  @Override
  public synchronized int read(int descriptor, HoldSocketOption option) {
    calls.add("read " + descriptor + " " + option);
    return readBack.getOrDefault(option, Boolean.TRUE.equals(lastSet.get(option)) ? 1 : 0);
  }

  @Override
  public synchronized int bindWildcard(int descriptor, boolean ipv6, int port) {
    calls.add("bind " + descriptor + " " + (ipv6 ? "inet6" : "inet") + " " + port);
    return binds.getAndIncrement() < failedBinds ? -48 : bindResult;
  }

  @Override
  public synchronized int bindAddress(int descriptor, InetAddress address, int port) {
    calls.add("bind " + descriptor + " " + address.getHostAddress() + " " + port);
    if (!bindResults.isEmpty()) {
      return bindResults.removeFirst();
    }
    return binds.getAndIncrement() < failedBinds ? -48 : bindResult;
  }

  @Override
  public int duplicate(int descriptor) {
    throw new UnsupportedOperationException("this binding copies no descriptor");
  }

  @Override
  public int fileType(int descriptor) {
    throw new UnsupportedOperationException("this binding reads no descriptor");
  }

  @Override
  public DescriptorListing listDescriptors(long pid, int capacity) {
    throw new UnsupportedOperationException("this binding lists no descriptor");
  }

  @Override
  public SocketAnswer socketOf(long pid, int descriptor) {
    throw new UnsupportedOperationException("this binding reads no socket");
  }

  @Override
  public synchronized int close(int descriptor) {
    calls.add("close " + descriptor);
    return closeResults.getOrDefault(descriptor, 0);
  }
}
