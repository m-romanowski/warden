package dev.marcinromanowski.warden.core;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

record ProcessInfoCells(Map<String, String> verdicts) {

  static ProcessInfoCells parsed(String output) {
    Map<String, String> verdicts = new LinkedHashMap<>();
    output.lines()
        .map(line -> line.split("\\|", -1))
        .filter(fields -> fields.length == 4)
        .forEach(fields -> verdicts.put(key(fields[0], fields[1], fields[2]), fields[3]));
    return new ProcessInfoCells(verdicts);
  }

  static String marked(String phase, String output) {
    return output.lines()
        .map(line -> phase + "|" + line + "\n")
        .reduce("", String::concat);
  }

  static Map<String, String> expected(List<String> phases, List<String> channels, List<String> labels, String verdict) {
    Map<String, String> verdicts = new LinkedHashMap<>();
    for (String phase : phases) {
      for (String channel : channels) {
        for (String label : labels) {
          verdicts.put(key(phase, channel, label), verdict);
        }
      }
    }
    return verdicts;
  }

  private static String key(String phase, String channel, String label) {
    return phase + "|" + channel + "|" + label;
  }
}
