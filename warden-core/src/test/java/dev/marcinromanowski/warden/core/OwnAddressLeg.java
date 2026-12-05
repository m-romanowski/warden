package dev.marcinromanowski.warden.core;

import java.util.List;

record OwnAddressLeg(List<String> curl, List<String> lines, List<String> received) {

  void print(String name) {
    List<String> decisions = lines.stream()
        .filter(line -> line.contains(" decision=") || line.contains(" refused="))
        .toList();
    System.out.println("[own address " + name + "] proxy lines=" + decisions + " listener received=" + received + " curl=" + curl);
  }
}
